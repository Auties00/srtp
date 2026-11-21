package com.github.auties00.srtp;

import com.github.auties00.srtp.internal.CtrCipher;
import com.github.auties00.srtp.internal.F8Cipher;
import com.github.auties00.srtp.internal.GcmCipher;
import com.github.auties00.srtp.internal.HmacAuthenticator;
import com.github.auties00.srtp.internal.SessionKeys;

/**
 * The state shared by the RTP and RTCP crypto contexts: the synchronization source, the policy, the current
 * session keys, and the cipher and authenticator instances built from them. It also holds the reusable
 * initialization-vector, tag and staging buffers, so that the transforms allocate nothing on the hot path
 * beyond what the JDK's AES-GCM and AES-CTR initialization allocates internally.
 *
 * <p>When the key-derivation rate is zero, the case for every standard SDES and DTLS-SRTP session, the keys
 * are derived once and the engines are built once. A non-zero rate makes the keys change over time: as the
 * packet index crosses a {@code rate}-packet boundary the engines are transparently rebuilt from freshly
 * derived keys (RFC 3711 section 4.3.1).
 *
 * <p>A context is bound to a single stream and is not thread-safe.
 */
abstract sealed class BaseSrtpCryptoContext permits SrtpCryptoContext, SrtcpCryptoContext {
    /** The number of packets tracked by the replay window. */
    static final int REPLAY_WINDOW_SIZE = 64;

    private static final int MIN_STAGING = 2048;

    /** The source; changed only by {@link #rebind(long)}, before the context is shared. */
    long ssrc;
    final SrtpPolicy policy;
    final int tagLength;
    final long keyDerivationRate;

    private final byte[] masterKey;
    private final byte[] masterSalt;
    private long currentInterval;

    /** The session salt, copied so that closing the factory that derived it cannot change it under the context. */
    byte[] salt;
    CtrCipher ctrCipher;
    GcmCipher gcmCipher;
    F8Cipher f8Cipher;
    HmacAuthenticator hmac;

    /** Reusable 16-byte initialization vector; AES-GCM uses only the first twelve bytes. */
    final byte[] iv = new byte[16];
    /** Reusable scratch for the locally computed authentication tag during verification. */
    final byte[] computedTag = new byte[20];

    /**
     * The eviction epoch of the {@link SrtpTransformer} that holds the context, at the last packet it transformed;
     * written by the thread driving the source, read when the transformer evicts.
     */
    long lastUse;

    /** Whether a {@link SrtpTransformer} created the context to protect, which makes it exempt from eviction. */
    boolean protecting;

    /** The array a packet held in a direct buffer is transformed in, grown on demand. */
    private byte[] staging = new byte[0];
    /** The packet over {@link #staging}, recreated when the array grows. */
    private SrtpPacket stagingPacket;

    BaseSrtpCryptoContext(long ssrc, SrtpPolicy policy, SessionKeys initialKeys,
                          byte[] masterKey, byte[] masterSalt, long keyDerivationRate) {
        this.ssrc = ssrc;
        this.policy = policy;
        this.tagLength = policy.authenticationTagLength();
        this.keyDerivationRate = keyDerivationRate;
        this.currentInterval = 0;
        // the master material is retained only when it is needed to re-derive keys over time
        this.masterKey = keyDerivationRate == 0 ? null : masterKey.clone();
        this.masterSalt = keyDerivationRate == 0 ? null : masterSalt.clone();
        buildEngines(initialKeys);
    }

    private void buildEngines(SessionKeys sessionKeys) {
        if (hmac != null) {
            hmac.destroy();
        }
        this.salt = sessionKeys.salt().clone();
        this.ctrCipher = policy.encryption() == SrtpPolicy.Encryption.AES_CTR
                ? new CtrCipher(sessionKeys.encryptionKey()) : null;
        this.gcmCipher = policy.encryption() == SrtpPolicy.Encryption.AES_GCM
                || policy.authentication() == SrtpPolicy.Authentication.AES_GCM
                ? new GcmCipher(sessionKeys.encryptionKey()) : null;
        this.f8Cipher = policy.encryption() == SrtpPolicy.Encryption.AES_F8
                ? new F8Cipher(sessionKeys.encryptionKey(), sessionKeys.salt()) : null;
        this.hmac = policy.authentication() == SrtpPolicy.Authentication.HMAC_SHA1
                ? new HmacAuthenticator(sessionKeys.authenticationKey(), tagLength) : null;
    }

    /**
     * Re-derives the session keys and rebuilds the engines when a non-zero key-derivation rate carries the
     * packet {@code index} into a new derivation interval. A no-op when the rate is zero.
     */
    final void selectInterval(long index) {
        if (keyDerivationRate == 0) {
            return;
        }
        var interval = Long.divideUnsigned(index, keyDerivationRate);
        if (interval == currentInterval) {
            return;
        }
        currentInterval = interval;
        buildEngines(deriveSessionKeys(masterKey, masterSalt, policy, interval));
    }

    /**
     * Binds the context to another source, with the per-source state of a new context: no packet seen, an empty
     * replay window, rollover counter or index zero. The keys and engines are kept, which is only valid when the
     * key-derivation rate is zero, so that they do not depend on the packet index.
     */
    final void rebind(long ssrc) {
        this.ssrc = ssrc;
        resetStream();
    }

    /** Forgets the per-source state, as if no packet had been transformed. */
    abstract void resetStream();

    /** Derives the session keys for the given interval, using the RTP or RTCP labels as appropriate. */
    abstract SessionKeys deriveSessionKeys(byte[] masterKey, byte[] masterSalt, SrtpPolicy policy,
                                           long interval);

    /**
     * Copies a packet held in a direct buffer into the staging array, with room for {@code extra} more bytes or
     * the packet's own spare room if that is smaller, and returns the array-backed packet to transform.
     */
    final SrtpPacket stageIn(SrtpPacket direct, int extra) {
        var length = direct.length();
        var room = Math.min(extra, direct.tailroom());
        var needed = length + room;
        if (staging.length < needed) {
            staging = new byte[Math.max(needed, Math.max(MIN_STAGING, staging.length * 2))];
            stagingPacket = new SrtpPacket(staging, 0, 0);
        }
        direct.directBuffer().get(direct.offset(), staging, 0, length);
        stagingPacket.restage(length, needed);
        return stagingPacket;
    }

    /** Copies a transformed staging packet back into the direct buffer it was staged from. */
    final void stageOut(SrtpPacket direct, SrtpPacket staged) {
        // the limit moves first: an absolute put must stay below it
        direct.setLength(staged.length());
        direct.directBuffer().put(direct.offset(), staging, 0, staged.length());
    }

    /** {@return the synchronization source this context is bound to} */
    public final long ssrc() {
        return ssrc;
    }

    /** {@return the policy this context enforces} */
    public final SrtpPolicy policy() {
        return policy;
    }

    /**
     * {@return the number of bytes {@code protect} appends to a packet}
     *
     * <p>This is the authentication tag for SRTP, and the tag plus the index word for SRTCP. It depends only
     * on the policy, so it can be computed once and used to size buffers up front: if a {@link SrtpPacket}'s
     * backing store has at least this many spare bytes after the packet, protection transforms it entirely in
     * place, without reallocating.
     */
    public abstract int protectionOverhead();
}
