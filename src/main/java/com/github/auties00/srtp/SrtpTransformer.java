package com.github.auties00.srtp;

import com.github.auties00.srtp.internal.RtpUtils;
import com.github.auties00.srtp.internal.SourceTable;
import com.github.auties00.srtp.internal.SrtcpUtils;

import java.util.ArrayList;
import java.util.Comparator;

/**
 * A high-level facade that protects and unprotects whole streams without the caller having to track a context
 * per source.
 *
 * <p>The transformer reads the synchronization source straight from each packet and looks up, creating on
 * first use, the matching {@link SrtpCryptoContext} or {@link SrtcpCryptoContext}. It is the convenient entry
 * point for a session that multiplexes several sources; a caller that wants full control over context
 * lifetime and rollover counters can use {@link SrtpContextFactory} directly.
 *
 * <p>Contexts for different sources are held in concurrent tables keyed by the primitive source identifier,
 * whose lookups take no lock and allocate nothing, so packets from different sources may be processed on
 * different threads. A single source, however, is a single ordered stream: do not drive the same source from
 * more than one thread at a time.
 *
 * <h2>Untrusted sources</h2>
 *
 * <p>An unprotected packet from a source not seen before creates a context only once it authenticates, so packets
 * forged with arbitrary sources cannot grow the tables. When the key-derivation rate is zero, the case for every
 * SDES and DTLS-SRTP session, such a packet is authenticated by one spare context the transformer rebinds to each
 * new source, so a forged packet with a fresh source costs no more than one with a known source; the spare joins
 * the table when its packet authenticates. With a non-zero rate every such packet builds a context of its own.
 *
 * <p>A peer that holds the keys can still authenticate a packet for every source it invents. A transformer built
 * with {@link #SrtpTransformer(SrtpContextFactory, int)} bounds the contexts it creates for unprotected packets:
 * once a table holds the bound, admitting a new source first evicts the least recently used eighth of the sources
 * that only unprotect, so memory stays bounded and admission costs constant time on average. An evicted source that
 * sends again starts over as a new one, from rollover counter zero with an empty replay window. Contexts created to
 * protect are never evicted, since restarting their index would reuse keystream.
 */
public final class SrtpTransformer implements AutoCloseable {
    private final SrtpContextFactory factory;
    private final SourceTable<SrtpCryptoContext> rtpContexts = new SourceTable<>();
    private final SourceTable<SrtcpCryptoContext> rtcpContexts = new SourceTable<>();

    /** The most contexts each table admits for unprotected packets. */
    private final int maxSources;

    /** Serializes the authentication of packets from unknown sources and the admission of their contexts. */
    private final Object admissionLock = new Object();

    /**
     * Grows by one at every admission; a context records it at every packet, so a lower value means a source that
     * was idle across more admissions. Written under {@link #admissionLock}.
     */
    private volatile long epoch;

    /** The spare RTP context rebound to each unknown source, or {@code null}; guarded by {@link #admissionLock}. */
    private SrtpCryptoContext spareRtp;

    /** The spare RTCP context rebound to each unknown source, or {@code null}; guarded by {@link #admissionLock}. */
    private SrtcpCryptoContext spareRtcp;

    /**
     * Creates a transformer for a standard crypto suite.
     *
     * @param masterKey  the master key
     * @param masterSalt the master salt
     * @param suite      the crypto suite to enforce
     */
    public SrtpTransformer(byte[] masterKey, byte[] masterSalt, SrtpCryptoSuite suite) {
        this(new SrtpContextFactory(masterKey, masterSalt, suite));
    }

    /**
     * Creates a transformer backed by an existing factory. The transformer takes ownership of the factory and
     * closes it when {@link #close()} is called.
     *
     * @param factory the factory that derives session keys and creates contexts
     */
    public SrtpTransformer(SrtpContextFactory factory) {
        this(factory, Integer.MAX_VALUE);
    }

    /**
     * Creates a transformer backed by an existing factory that keeps at most {@code maxSources} RTP and at most
     * {@code maxSources} RTCP contexts for unprotected packets, evicting the least recently used ones as described
     * in the class documentation. The transformer takes ownership of the factory and closes it when
     * {@link #close()} is called.
     *
     * @param factory    the factory that derives session keys and creates contexts
     * @param maxSources the most sources each table keeps for unprotected packets, at least one
     * @throws IllegalArgumentException if {@code maxSources} is less than one
     * @since 1.0.1
     */
    public SrtpTransformer(SrtpContextFactory factory, int maxSources) {
        if (maxSources < 1) {
            throw new IllegalArgumentException("maxSources must be at least 1: " + maxSources);
        }
        this.factory = factory;
        this.maxSources = maxSources;
    }

    /**
     * Protects an outgoing RTP packet, routed by its synchronization source.
     *
     * @param packet the RTP packet to protect
     * @return the outcome of the transformation
     */
    public SrtpErrorStatus protectRtp(SrtpPacket packet) {
        if (packet.length() < RtpUtils.FIXED_HEADER_LENGTH) {
            return SrtpErrorStatus.INVALID_PACKET;
        }
        var ssrc = rtpSsrc(packet);
        var context = rtpContexts.get(ssrc);
        if (context == null) {
            context = rtpContexts.computeIfAbsent(ssrc, this::newProtectingRtp);
        } else if (!context.protecting) {
            context.protecting = true;
        }
        return context.protect(packet);
    }

    /**
     * Protects an outgoing RTP packet into another packet, routed by its synchronization source, leaving the
     * source unchanged; see {@link SrtpCryptoContext#protect(SrtpPacket, SrtpPacket)}.
     *
     * @param source      the RTP packet to protect, not modified
     * @param destination where the SRTP packet is written
     * @return the outcome of the transformation
     * @throws IllegalArgumentException if the destination's backing store is too small
     * @since 1.0.1
     */
    public SrtpErrorStatus protectRtp(SrtpPacket source, SrtpPacket destination) {
        if (source.length() < RtpUtils.FIXED_HEADER_LENGTH) {
            return SrtpErrorStatus.INVALID_PACKET;
        }
        var ssrc = rtpSsrc(source);
        var context = rtpContexts.get(ssrc);
        if (context == null) {
            context = rtpContexts.computeIfAbsent(ssrc, this::newProtectingRtp);
        } else if (!context.protecting) {
            context.protecting = true;
        }
        return context.protect(source, destination);
    }

    /**
     * Unprotects an incoming SRTP packet, routed by its synchronization source.
     *
     * @param packet the SRTP packet to unprotect
     * @return the outcome of the transformation
     */
    public SrtpErrorStatus unprotectRtp(SrtpPacket packet) {
        if (packet.length() < RtpUtils.FIXED_HEADER_LENGTH) {
            return SrtpErrorStatus.INVALID_PACKET;
        }
        var ssrc = rtpSsrc(packet);
        var context = rtpContexts.get(ssrc);
        if (context == null) {
            synchronized (admissionLock) {
                context = rtpContexts.get(ssrc);
                if (context == null) {
                    var candidate = spareRtp;
                    if (candidate == null || factory.keyDerivationRate() != 0) {
                        candidate = factory.newRtpContext(ssrc);
                    } else {
                        candidate.rebind(ssrc);
                    }
                    var status = candidate.unprotect(packet);
                    if (status == SrtpErrorStatus.OK) {
                        spareRtp = null;
                        admit(rtpContexts, ssrc, candidate);
                    } else {
                        spareRtp = candidate;
                    }
                    return status;
                }
            }
        }
        touch(context);
        return context.unprotect(packet);
    }

    /**
     * Protects an outgoing RTCP packet, routed by its sender's synchronization source.
     *
     * @param packet the RTCP packet to protect
     * @return the outcome of the transformation
     */
    public SrtpErrorStatus protectRtcp(SrtpPacket packet) {
        if (packet.length() < SrtcpUtils.HEADER_LENGTH) {
            return SrtpErrorStatus.INVALID_PACKET;
        }
        var ssrc = rtcpSsrc(packet);
        var context = rtcpContexts.get(ssrc);
        if (context == null) {
            context = rtcpContexts.computeIfAbsent(ssrc, this::newProtectingRtcp);
        } else if (!context.protecting) {
            context.protecting = true;
        }
        return context.protect(packet);
    }

    /**
     * Unprotects an incoming SRTCP packet, routed by its sender's synchronization source.
     *
     * @param packet the SRTCP packet to unprotect
     * @return the outcome of the transformation
     */
    public SrtpErrorStatus unprotectRtcp(SrtpPacket packet) {
        if (packet.length() < SrtcpUtils.HEADER_LENGTH) {
            return SrtpErrorStatus.INVALID_PACKET;
        }
        var ssrc = rtcpSsrc(packet);
        var context = rtcpContexts.get(ssrc);
        if (context == null) {
            synchronized (admissionLock) {
                context = rtcpContexts.get(ssrc);
                if (context == null) {
                    var candidate = spareRtcp;
                    if (candidate == null || factory.keyDerivationRate() != 0) {
                        candidate = factory.newRtcpContext(ssrc);
                    } else {
                        candidate.rebind(ssrc);
                    }
                    var status = candidate.unprotect(packet);
                    if (status == SrtpErrorStatus.OK) {
                        spareRtcp = null;
                        admit(rtcpContexts, ssrc, candidate);
                    } else {
                        spareRtcp = candidate;
                    }
                    return status;
                }
            }
        }
        touch(context);
        return context.unprotect(packet);
    }

    private SrtpCryptoContext newProtectingRtp(long ssrc) {
        var context = factory.newRtpContext(ssrc);
        context.protecting = true;
        return context;
    }

    private SrtcpCryptoContext newProtectingRtcp(long ssrc) {
        var context = factory.newRtcpContext(ssrc);
        context.protecting = true;
        return context;
    }

    /** Records that a context transformed a packet in the current eviction epoch. */
    private void touch(BaseSrtpCryptoContext context) {
        var current = epoch;
        if (context.lastUse != current) {
            context.lastUse = current;
        }
    }

    /**
     * Inserts a context that authenticated its first packet, first evicting the least recently used eighth of the
     * table's unprotecting contexts when the table holds {@link #maxSources} of them; the caller holds
     * {@link #admissionLock}.
     */
    private <C extends BaseSrtpCryptoContext> void admit(SourceTable<C> table, long ssrc, C context) {
        var next = epoch + 1;
        epoch = next;
        context.lastUse = next;
        if (table.size() >= maxSources) {
            evict(table);
        }
        table.putIfAbsent(ssrc, context);
    }

    /** Removes the least recently used eighth, at least one, of a table's unprotecting contexts once they fill it. */
    private <C extends BaseSrtpCryptoContext> void evict(SourceTable<C> table) {
        var candidates = new ArrayList<C>(table.size());
        table.forEach(context -> {
            if (!context.protecting) {
                candidates.add(context);
            }
        });
        if (candidates.size() < maxSources) {
            return;
        }
        candidates.sort(Comparator.comparingLong(context -> context.lastUse));
        var count = Math.max(1, candidates.size() / 8);
        for (var index = 0; index < count; index++) {
            table.remove(candidates.get(index).ssrc());
        }
    }

    /** {@return the factory backing this transformer} */
    public SrtpContextFactory factory() {
        return factory;
    }

    /** Closes the backing factory, wiping its key material. */
    @Override
    public void close() {
        factory.close();
    }

    /**
     * Forgets the RTP and RTCP contexts of a source, for example once it sent an RTCP BYE. A later packet of the
     * source starts a fresh context, with a fresh replay window, from rollover counter zero.
     *
     * @param ssrc the synchronization source, an unsigned 32-bit value
     * @return whether the source had a context
     * @since 1.0.1
     */
    public boolean removeSource(long ssrc) {
        var rtp = rtpContexts.remove(ssrc) != null;
        var rtcp = rtcpContexts.remove(ssrc) != null;
        return rtp || rtcp;
    }

    /**
     * {@return the number of sources with an RTP or an RTCP context}
     *
     * @since 1.0.1
     */
    public int sourceCount() {
        var count = rtpContexts.size();
        var counted = new long[]{count};
        rtcpContexts.forEach(context -> {
            if (rtpContexts.get(context.ssrc()) == null) {
                counted[0]++;
            }
        });
        return (int) counted[0];
    }

    private static long rtpSsrc(SrtpPacket packet) {
        if (packet.hasArray()) {
            return RtpUtils.ssrc(packet.buffer(), packet.offset());
        }
        return bigEndianInt(packet.directBuffer(), packet.offset() + 8);
    }

    private static long rtcpSsrc(SrtpPacket packet) {
        if (packet.hasArray()) {
            return SrtcpUtils.ssrc(packet.buffer(), packet.offset());
        }
        return bigEndianInt(packet.directBuffer(), packet.offset() + 4);
    }

    private static long bigEndianInt(java.nio.ByteBuffer buffer, int index) {
        var value = buffer.getInt(index);
        return Integer.toUnsignedLong(buffer.order() == java.nio.ByteOrder.BIG_ENDIAN ? value : Integer.reverseBytes(value));
    }
}
