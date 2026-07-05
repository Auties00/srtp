package com.github.auties00.srtp;

import com.github.auties00.srtp.internal.RtpUtils;
import com.github.auties00.srtp.internal.SrtcpUtils;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * A high-level facade that protects and unprotects whole streams without the caller having to track a context
 * per source.
 *
 * <p>The transformer reads the synchronization source straight from each packet and looks up, creating on
 * first use, the matching {@link SrtpCryptoContext} or {@link SrtcpCryptoContext}. It is the convenient entry
 * point for a session that multiplexes several sources; a caller that wants full control over context
 * lifetime and rollover counters can use {@link SrtpContextFactory} directly.
 *
 * <p>Contexts for different sources are held in concurrent maps, so packets from different sources may be
 * processed on different threads. A single source, however, is a single ordered stream: do not drive the same
 * source from more than one thread at a time.
 */
public final class SrtpTransformer implements AutoCloseable {
    private final SrtpContextFactory factory;
    private final Map<Long, SrtpCryptoContext> rtpContexts = new ConcurrentHashMap<>();
    private final Map<Long, SrtcpCryptoContext> rtcpContexts = new ConcurrentHashMap<>();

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
        return rtpContext(RtpUtils.ssrc(packet.buffer(), packet.offset())).protect(packet);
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
        return rtpContext(RtpUtils.ssrc(packet.buffer(), packet.offset())).unprotect(packet);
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
        return rtcpContext(SrtcpUtils.ssrc(packet.buffer(), packet.offset())).protect(packet);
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
        return rtcpContext(SrtcpUtils.ssrc(packet.buffer(), packet.offset())).unprotect(packet);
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

    private SrtpCryptoContext rtpContext(long ssrc) {
        return rtpContexts.computeIfAbsent(ssrc, factory::newRtpContext);
    }

    private SrtcpCryptoContext rtcpContext(long ssrc) {
        return rtcpContexts.computeIfAbsent(ssrc, factory::newRtcpContext);
    }
}
