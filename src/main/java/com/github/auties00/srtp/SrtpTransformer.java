package com.github.auties00.srtp;

import com.github.auties00.srtp.internal.RtpUtils;
import com.github.auties00.srtp.internal.SourceTable;
import com.github.auties00.srtp.internal.SrtcpUtils;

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
 * <p>An unprotected packet from a source not seen before creates a context only once it authenticates, so packets
 * forged with arbitrary sources cannot grow the tables.
 */
public final class SrtpTransformer implements AutoCloseable {
    private final SrtpContextFactory factory;
    private final SourceTable<SrtpCryptoContext> rtpContexts = new SourceTable<>();
    private final SourceTable<SrtcpCryptoContext> rtcpContexts = new SourceTable<>();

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
        this.factory = factory;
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
        return rtpContexts.computeIfAbsent(rtpSsrc(packet), factory::newRtpContext).protect(packet);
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
        if (context != null) {
            return context.unprotect(packet);
        }
        var candidate = factory.newRtpContext(ssrc);
        var status = candidate.unprotect(packet);
        if (status == SrtpErrorStatus.OK) {
            rtpContexts.putIfAbsent(ssrc, candidate);
        }
        return status;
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
        return rtcpContexts.computeIfAbsent(rtcpSsrc(packet), factory::newRtcpContext).protect(packet);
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
        if (context != null) {
            return context.unprotect(packet);
        }
        var candidate = factory.newRtcpContext(ssrc);
        var status = candidate.unprotect(packet);
        if (status == SrtpErrorStatus.OK) {
            rtcpContexts.putIfAbsent(ssrc, candidate);
        }
        return status;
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
