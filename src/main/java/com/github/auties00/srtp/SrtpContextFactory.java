package com.github.auties00.srtp;

import com.github.auties00.srtp.internal.SessionKeys;
import com.github.auties00.srtp.internal.SrtcpUtils;
import com.github.auties00.srtp.internal.SrtpKeyDerivation;

import java.util.Arrays;
import java.util.Objects;

/**
 * Derives session keys from a master key and salt once, then hands out per-source crypto contexts that share
 * them.
 *
 * <p>In SRTP the session keys depend only on the master key, the master salt and the derivation label, not on
 * the synchronization source: every source in a session shares the same session keys and differs only in the
 * per-packet initialization vector and the packet-index state. The factory therefore runs the key-derivation
 * function exactly once for RTP and once for RTCP, and every {@link SrtpCryptoContext} and
 * {@link SrtcpCryptoContext} it produces reuses that material.
 *
 * <p>The factory keeps a private copy of the master key and salt so that callers may wipe their own. Closing
 * the factory overwrites all retained key material with zeros; contexts already produced keep working, as
 * they hold their own copies of the derived keys.
 */
public final class SrtpContextFactory implements AutoCloseable {
    private final SrtpPolicy srtpPolicy;
    private final SrtpPolicy srtcpPolicy;
    private final SessionKeys rtpKeys;
    private final SessionKeys rtcpKeys;
    private final byte[] masterKey;
    private final byte[] masterSalt;
    private final long keyDerivationRate;
    private volatile boolean closed;
    /** The number of contexts created, counted without synchronization; for tests only. */
    int contextsCreated;

    /**
     * Creates a factory for a standard crypto suite, protecting RTP with {@link SrtpCryptoSuite#policy()} and RTCP
     * with {@link SrtpCryptoSuite#srtcpPolicy()}.
     *
     * @param masterKey  the master key, whose length must match {@link SrtpCryptoSuite#masterKeyLength()}
     * @param masterSalt the master salt, whose length must match {@link SrtpCryptoSuite#masterSaltLength()}
     * @param suite      the crypto suite to enforce
     * @throws SrtpException if the keying material has the wrong length
     */
    public SrtpContextFactory(byte[] masterKey, byte[] masterSalt, SrtpCryptoSuite suite) {
        this(masterKey, masterSalt, checkSuite(suite, masterKey, masterSalt), suite.srtcpPolicy());
    }

    /**
     * Creates a factory with explicit, possibly non-standard, policies for RTP and RTCP.
     *
     * @param masterKey   the master key
     * @param masterSalt  the master salt
     * @param srtpPolicy  the policy for RTP
     * @param srtcpPolicy the policy for RTCP
     * @throws SrtpException if the master salt is longer than a key-derivation block
     */
    public SrtpContextFactory(byte[] masterKey, byte[] masterSalt,
                              SrtpPolicy srtpPolicy, SrtpPolicy srtcpPolicy) {
        this(masterKey, masterSalt, srtpPolicy, srtcpPolicy, 0);
    }

    /**
     * Creates a factory with explicit policies and a key-derivation rate.
     *
     * <p>A rate of {@code 0}, the case for every standard SDES and DTLS-SRTP session, derives the session
     * keys once and shares them across all sources. A non-zero rate makes the derived keys change every
     * {@code keyDerivationRate} packets, so contexts re-derive over time (RFC 3711 section 4.3.1) and no
     * longer share key material.
     *
     * @param masterKey         the master key
     * @param masterSalt        the master salt
     * @param srtpPolicy        the policy for RTP
     * @param srtcpPolicy       the policy for RTCP
     * @param keyDerivationRate the key-derivation rate; {@code 0} to derive the session keys once
     * @throws SrtpException if the master salt is longer than a key-derivation block or the rate is negative
     */
    public SrtpContextFactory(byte[] masterKey, byte[] masterSalt,
                              SrtpPolicy srtpPolicy, SrtpPolicy srtcpPolicy, long keyDerivationRate) {
        Objects.requireNonNull(masterKey, "masterKey");
        Objects.requireNonNull(masterSalt, "masterSalt");
        this.srtpPolicy = Objects.requireNonNull(srtpPolicy, "srtpPolicy");
        this.srtcpPolicy = Objects.requireNonNull(srtcpPolicy, "srtcpPolicy");
        if (masterSalt.length > 16) {
            throw new SrtpException("master salt cannot exceed 16 bytes");
        }
        if (keyDerivationRate < 0) {
            throw new SrtpException("key-derivation rate cannot be negative");
        }
        this.keyDerivationRate = keyDerivationRate;
        this.masterKey = masterKey.clone();
        this.masterSalt = masterSalt.clone();
        this.rtpKeys = SrtpKeyDerivation.deriveRtp(this.masterKey, this.masterSalt, srtpPolicy);
        this.rtcpKeys = SrtpKeyDerivation.deriveRtcp(this.masterKey, this.masterSalt, srtcpPolicy);
    }

    /**
     * Creates an RTP context for a source, starting from the given rollover counter.
     *
     * @param ssrc     the synchronization source
     * @param rollover the initial rollover counter, normally {@code 0}
     * @return a context bound to the source
     */
    public SrtpCryptoContext newRtpContext(long ssrc, int rollover) {
        ensureOpen();
        contextsCreated++;
        return new SrtpCryptoContext(ssrc, rollover, srtpPolicy, rtpKeys, masterKey, masterSalt,
                keyDerivationRate);
    }

    /**
     * Creates an RTP context for a source, starting from rollover counter zero.
     *
     * @param ssrc the synchronization source
     * @return a context bound to the source
     */
    public SrtpCryptoContext newRtpContext(long ssrc) {
        return newRtpContext(ssrc, 0);
    }

    /**
     * Creates an RTCP context for a source.
     *
     * @param ssrc the synchronization source
     * @return a context bound to the source
     */
    public SrtcpCryptoContext newRtcpContext(long ssrc) {
        ensureOpen();
        contextsCreated++;
        return new SrtcpCryptoContext(ssrc, srtcpPolicy, rtcpKeys, masterKey, masterSalt,
                keyDerivationRate);
    }

    /** {@return the policy enforced for RTP} */
    public SrtpPolicy srtpPolicy() {
        return srtpPolicy;
    }

    /** {@return the policy enforced for RTCP} */
    public SrtpPolicy srtcpPolicy() {
        return srtcpPolicy;
    }

    /**
     * {@return the number of bytes protecting an RTP packet appends}
     *
     * <p>Size an outbound buffer as {@code rtpPayloadLength + rtpProtectionOverhead()} to let
     * {@link SrtpCryptoContext#protect} run entirely in place, without reallocating.
     */
    public int rtpProtectionOverhead() {
        // cryptex may also insert a four-byte empty extension when CSRCs are present without one
        return srtpPolicy.authenticationTagLength() + (srtpPolicy.cryptex() ? 4 : 0);
    }

    /**
     * {@return the number of bytes protecting an RTCP packet appends}
     *
     * <p>This is the authentication tag plus the four-byte SRTCP index word.
     */
    public int rtcpProtectionOverhead() {
        return srtcpPolicy.authenticationTagLength() + SrtcpUtils.INDEX_LENGTH;
    }

    /** Overwrites the retained master key, master salt and derived session keys with zeros. */
    @Override
    public void close() {
        if (closed) {
            return;
        }
        closed = true;
        rtpKeys.destroy();
        rtcpKeys.destroy();
        Arrays.fill(masterKey, (byte) 0);
        Arrays.fill(masterSalt, (byte) 0);
    }

    private void ensureOpen() {
        if (closed) {
            throw new IllegalStateException("this SrtpContextFactory has been closed");
        }
    }

    private static SrtpPolicy checkSuite(SrtpCryptoSuite suite, byte[] masterKey, byte[] masterSalt) {
        Objects.requireNonNull(suite, "suite");
        Objects.requireNonNull(masterKey, "masterKey");
        Objects.requireNonNull(masterSalt, "masterSalt");
        if (masterKey.length != suite.masterKeyLength()) {
            throw new SrtpException(suite + " requires a " + suite.masterKeyLength()
                    + "-byte master key, but got " + masterKey.length);
        }
        if (masterSalt.length != suite.masterSaltLength()) {
            throw new SrtpException(suite + " requires a " + suite.masterSaltLength()
                    + "-byte master salt, but got " + masterSalt.length);
        }
        return suite.policy();
    }
}
