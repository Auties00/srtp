package com.github.auties00.srtp;

import com.github.auties00.srtp.internal.RetiredSources;
import com.github.auties00.srtp.internal.RtpUtils;
import com.github.auties00.srtp.internal.SourceTable;
import com.github.auties00.srtp.internal.SrtcpUtils;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.function.LongFunction;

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
 * forged with arbitrary sources cannot grow the tables. Such a packet is authenticated by one spare context the
 * transformer rebinds to each new source, keeping the session keys it derived, so a forged packet with a fresh
 * source costs no more than one with a known source, whatever the key-derivation rate; the spare joins the table
 * when its packet authenticates.
 *
 * <p>A peer that holds the keys can still authenticate a packet for every source it invents. A transformer built
 * with {@link #SrtpTransformer(SrtpContextFactory, int)} bounds the contexts it creates for unprotected packets:
 * once a table holds the bound, admitting a new source first evicts the least recently used eighth of the sources
 * that only unprotect, so memory stays bounded and admission costs constant time on average. Contexts created to
 * protect are never evicted, since restarting their index would reuse keystream.
 *
 * <p>Eviction keeps what replay protection needs: the highest index each evicted source authenticated and the replay
 * window below it, sixteen bytes per source, for the lifetime of the transformer, as RFC 3711 section 3.3.2 keeps a
 * replay list for the lifetime of the key. An evicted source that sends again resumes from that state, so it keeps
 * its rollover counter and a packet recorded before the eviction is still refused as a replay. A source a thread is
 * unprotecting a packet of is never evicted, so the state kept includes every index it accepted, whichever threads its
 * packets and the admissions of other sources arrive on. The transformer keeps
 * the state of at most {@value #RETIRED_PER_SOURCE} times the bound of evicted sources per table; once it holds that
 * many and its contexts fill the bound, a packet from a source it has never seen is refused with
 * {@link SrtpErrorStatus#KEY_EXPIRED} rather than evicting a source whose replay state could not be kept: the session
 * must be re-keyed to admit more sources.
 */
public final class SrtpTransformer implements AutoCloseable {
    private final SrtpContextFactory factory;
    private final SourceTable<SrtpCryptoContext> rtpContexts = new SourceTable<>();
    private final SourceTable<SrtcpCryptoContext> rtcpContexts = new SourceTable<>();

    /**
     * How many evicted sources a bounded transformer keeps the replay state of, per source of its bound.
     *
     * @since 1.0.1
     */
    public static final int RETIRED_PER_SOURCE = 64;

    /** The most contexts each table admits for unprotected packets. */
    private final int maxSources;

    /** The replay state of the RTP sources evicted from {@link #rtpContexts}; guarded by {@link #admissionLock}. */
    private final RetiredSources retiredRtp;

    /** The replay state of the RTCP sources evicted from {@link #rtcpContexts}; guarded by {@link #admissionLock}. */
    private final RetiredSources retiredRtcp;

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

    /** Whether {@link #close()} ran; a closed transformer transforms no packet. */
    private volatile boolean closed;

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
     * in the class documentation and keeping the replay state of the evicted ones. The transformer takes ownership of the factory and closes it when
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
        var retired = (int) Math.min((long) maxSources * RETIRED_PER_SOURCE, Integer.MAX_VALUE / 4);
        this.retiredRtp = new RetiredSources(retired);
        this.retiredRtcp = new RetiredSources(retired);
    }

    /**
     * Protects an outgoing RTP packet, routed by its synchronization source.
     *
     * @param packet the RTP packet to protect
     * @return the outcome of the transformation
     * @throws IllegalStateException if the transformer was closed
     */
    public SrtpErrorStatus protectRtp(SrtpPacket packet) {
        ensureOpen();
        if (packet.length() < RtpUtils.FIXED_HEADER_LENGTH) {
            return SrtpErrorStatus.INVALID_PACKET;
        }
        var ssrc = rtpSsrc(packet);
        var context = rtpContexts.get(ssrc);
        if (context == null) {
            context = newProtecting(rtpContexts, retiredRtp, ssrc, factory::newRtpContext);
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
     * @throws IllegalStateException    if the transformer was closed
     * @since 1.0.1
     */
    public SrtpErrorStatus protectRtp(SrtpPacket source, SrtpPacket destination) {
        ensureOpen();
        if (source.length() < RtpUtils.FIXED_HEADER_LENGTH) {
            return SrtpErrorStatus.INVALID_PACKET;
        }
        var ssrc = rtpSsrc(source);
        var context = rtpContexts.get(ssrc);
        if (context == null) {
            context = newProtecting(rtpContexts, retiredRtp, ssrc, factory::newRtpContext);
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
     * @throws IllegalStateException if the transformer was closed
     */
    public SrtpErrorStatus unprotectRtp(SrtpPacket packet) {
        ensureOpen();
        if (packet.length() < RtpUtils.FIXED_HEADER_LENGTH) {
            return SrtpErrorStatus.INVALID_PACKET;
        }
        var ssrc = rtpSsrc(packet);
        var context = rtpContexts.get(ssrc);
        while (true) {
            if (context == null || context.retired()) {
                synchronized (admissionLock) {
                    context = rtpContexts.get(ssrc);
                    if (context == null) {
                        var retired = retiredRtp.find(ssrc);
                        if (retired < 0 && !canAdmit(rtpContexts, retiredRtp)) {
                            return SrtpErrorStatus.KEY_EXPIRED;
                        }
                        var candidate = spareRtp;
                        if (candidate == null) {
                            candidate = factory.newRtpContext(ssrc);
                        } else {
                            candidate.rebind(ssrc);
                        }
                        if (retired >= 0) {
                            candidate.resumeStream(retiredRtp.index(retired), retiredRtp.window(retired));
                        }
                        var status = candidate.unprotect(packet);
                        if (status == SrtpErrorStatus.OK) {
                            spareRtp = null;
                            admit(rtpContexts, retiredRtp, ssrc, candidate);
                        } else {
                            spareRtp = candidate;
                        }
                        return status;
                    }
                }
            }
            var status = unprotectWith(context, packet);
            if (status != null) {
                return status;
            }
            context = null;
        }
    }

    /**
     * Protects an outgoing RTCP packet, routed by its sender's synchronization source.
     *
     * @param packet the RTCP packet to protect
     * @return the outcome of the transformation
     * @throws IllegalStateException if the transformer was closed
     */
    public SrtpErrorStatus protectRtcp(SrtpPacket packet) {
        ensureOpen();
        if (packet.length() < SrtcpUtils.HEADER_LENGTH) {
            return SrtpErrorStatus.INVALID_PACKET;
        }
        var ssrc = rtcpSsrc(packet);
        var context = rtcpContexts.get(ssrc);
        if (context == null) {
            context = newProtecting(rtcpContexts, retiredRtcp, ssrc, factory::newRtcpContext);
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
     * @throws IllegalStateException if the transformer was closed
     */
    public SrtpErrorStatus unprotectRtcp(SrtpPacket packet) {
        ensureOpen();
        if (packet.length() < SrtcpUtils.HEADER_LENGTH) {
            return SrtpErrorStatus.INVALID_PACKET;
        }
        var ssrc = rtcpSsrc(packet);
        var context = rtcpContexts.get(ssrc);
        while (true) {
            if (context == null || context.retired()) {
                synchronized (admissionLock) {
                    context = rtcpContexts.get(ssrc);
                    if (context == null) {
                        var retired = retiredRtcp.find(ssrc);
                        if (retired < 0 && !canAdmit(rtcpContexts, retiredRtcp)) {
                            return SrtpErrorStatus.KEY_EXPIRED;
                        }
                        var candidate = spareRtcp;
                        if (candidate == null) {
                            candidate = factory.newRtcpContext(ssrc);
                        } else {
                            candidate.rebind(ssrc);
                        }
                        if (retired >= 0) {
                            candidate.resumeStream(retiredRtcp.index(retired), retiredRtcp.window(retired));
                        }
                        var status = candidate.unprotect(packet);
                        if (status == SrtpErrorStatus.OK) {
                            spareRtcp = null;
                            admit(rtcpContexts, retiredRtcp, ssrc, candidate);
                        } else {
                            spareRtcp = candidate;
                        }
                        return status;
                    }
                }
            }
            var status = unprotectWith(context, packet);
            if (status != null) {
                return status;
            }
            context = null;
        }
    }

    /**
     * Creates and inserts the protecting context of a source that has none, resuming the replay state the source had
     * if it was evicted, so that state is never forgotten while the key lives.
     */
    private <C extends BaseSrtpCryptoContext> C newProtecting(SourceTable<C> table, RetiredSources retired, long ssrc,
                                                              LongFunction<C> creator) {
        synchronized (admissionLock) {
            var context = table.get(ssrc);
            if (context == null) {
                context = creator.apply(ssrc);
                var slot = retired.find(ssrc);
                if (slot >= 0) {
                    context.resumeStream(retired.index(slot), retired.window(slot));
                    retired.remove(ssrc);
                }
                context.protecting = true;
                table.putIfAbsent(ssrc, context);
            } else {
                context.protecting = true;
            }
            return context;
        }
    }

    /**
     * Unprotects a packet with the context of its source unless the context was evicted, holding the context so that
     * an eviction cannot snapshot its replay state while the packet is being authenticated.
     *
     * @return the outcome, or {@code null} if the context was evicted and the source must be looked up again
     */
    private SrtpErrorStatus unprotectWith(BaseSrtpCryptoContext context, SrtpPacket packet) {
        if (!context.enter()) {
            return null;
        }
        try {
            touch(context);
            return switch (context) {
                case SrtpCryptoContext rtp -> rtp.unprotect(packet);
                case SrtcpCryptoContext rtcp -> rtcp.unprotect(packet);
            };
        } finally {
            context.exit();
        }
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
    private <C extends BaseSrtpCryptoContext> void admit(SourceTable<C> table, RetiredSources retired, long ssrc,
                                                         C context) {
        var next = epoch + 1;
        epoch = next;
        context.lastUse = next;
        retired.remove(ssrc);
        if (table.size() >= maxSources) {
            evict(table, retired);
        }
        table.putIfAbsent(ssrc, context);
    }

    /**
     * {@return whether a source with neither a context nor kept replay state can be admitted}: only while the table
     * has room or an eviction can keep the replay state of a source it evicts. The caller holds
     * {@link #admissionLock}.
     */
    private boolean canAdmit(SourceTable<?> table, RetiredSources retired) {
        return table.size() < maxSources || retired.remaining() > 0;
    }

    /**
     * Removes the least recently used eighth, at least one, of a table's unprotecting contexts once they fill it,
     * keeping the replay state of each, and fewer when there is no room to keep that many. A context a thread is
     * unprotecting with is skipped for the next least recently used one, since its replay state is still changing.
     */
    private <C extends BaseSrtpCryptoContext> void evict(SourceTable<C> table, RetiredSources retired) {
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
        var evicted = 0;
        for (var index = 0; index < candidates.size() && evicted < count; index++) {
            var context = candidates.get(index);
            if (!context.retire()) {
                continue;
            }
            if (context.protecting) {
                context.unretire();
                continue;
            }
            var highest = context.retiredIndex();
            if (highest >= 0 && !retired.put(context.ssrc(), highest, context.retiredWindow())) {
                context.unretire();
                return;
            }
            table.remove(context.ssrc());
            evicted++;
        }
    }

    /** {@return the factory backing this transformer} */
    public SrtpContextFactory factory() {
        return factory;
    }

    /**
     * Closes the backing factory and wipes the key material of every context the transformer created, the master key
     * and salt included; afterwards every transform throws {@link IllegalStateException}. It must not run while
     * another thread transforms a packet.
     */
    @Override
    public void close() {
        synchronized (admissionLock) {
            if (closed) {
                return;
            }
            closed = true;
            factory.close();
            rtpContexts.forEach(BaseSrtpCryptoContext::destroy);
            rtcpContexts.forEach(BaseSrtpCryptoContext::destroy);
            if (spareRtp != null) {
                spareRtp.destroy();
            }
            if (spareRtcp != null) {
                spareRtcp.destroy();
            }
        }
    }

    private void ensureOpen() {
        if (closed) {
            throw new IllegalStateException("this SrtpTransformer has been closed");
        }
    }

    /**
     * Forgets the RTP and RTCP contexts of a source, for example once it sent an RTCP BYE, together with the replay
     * state kept for it if it was evicted. A later packet of the source starts a fresh context, with a fresh replay
     * window, from rollover counter zero.
     *
     * @param ssrc the synchronization source, an unsigned 32-bit value
     * @return whether the source had a context or kept replay state
     * @since 1.0.1
     */
    public boolean removeSource(long ssrc) {
        synchronized (admissionLock) {
            var rtp = rtpContexts.remove(ssrc) != null;
            var rtcp = rtcpContexts.remove(ssrc) != null;
            var retired = retiredRtp.find(ssrc) >= 0 || retiredRtcp.find(ssrc) >= 0;
            retiredRtp.remove(ssrc);
            retiredRtcp.remove(ssrc);
            return rtp || rtcp || retired;
        }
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
