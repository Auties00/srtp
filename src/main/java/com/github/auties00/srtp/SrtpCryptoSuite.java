package com.github.auties00.srtp;

import com.github.auties00.srtp.SrtpPolicy.Authentication;
import com.github.auties00.srtp.SrtpPolicy.Encryption;

/**
 * The standard SRTP crypto suites, as negotiated by SDES (RFC 4568), DTLS-SRTP (RFC 5764) and the AES-GCM
 * profiles (RFC 7714). The enum constant names match the identifiers used on the wire, so a suite negotiated
 * as a string can be resolved with {@link #valueOf(String)} or {@link #fromLabel(String)}.
 *
 * <p>Each suite maps to an immutable {@link SrtpPolicy} through {@link #policy()}.
 */
public enum SrtpCryptoSuite {
    /** AES-128 counter mode with an 80-bit HMAC-SHA1 tag (RFC 4568). */
    AES_CM_128_HMAC_SHA1_80(new SrtpPolicy(Encryption.AES_CTR, 16, Authentication.HMAC_SHA1, 20, 10, 14)),

    /** AES-128 counter mode with a 32-bit HMAC-SHA1 tag (RFC 4568). */
    AES_CM_128_HMAC_SHA1_32(new SrtpPolicy(Encryption.AES_CTR, 16, Authentication.HMAC_SHA1, 20, 4, 14)),

    /** AES-256 counter mode with an 80-bit HMAC-SHA1 tag (RFC 6188). */
    AES_256_CM_HMAC_SHA1_80(new SrtpPolicy(Encryption.AES_CTR, 32, Authentication.HMAC_SHA1, 20, 10, 14)),

    /** AES-256 counter mode with a 32-bit HMAC-SHA1 tag (RFC 6188). */
    AES_256_CM_HMAC_SHA1_32(new SrtpPolicy(Encryption.AES_CTR, 32, Authentication.HMAC_SHA1, 20, 4, 14)),

    /** AES-128 Galois/Counter mode with a 128-bit AEAD tag (RFC 7714). */
    AEAD_AES_128_GCM(new SrtpPolicy(Encryption.AES_GCM, 16, Authentication.NULL, 0, 16, 12)),

    /** AES-256 Galois/Counter mode with a 128-bit AEAD tag (RFC 7714). */
    AEAD_AES_256_GCM(new SrtpPolicy(Encryption.AES_GCM, 32, Authentication.NULL, 0, 16, 12)),

    /** No encryption, 80-bit HMAC-SHA1 authentication only (RFC 4568). */
    NULL_HMAC_SHA1_80(new SrtpPolicy(Encryption.NULL, 0, Authentication.HMAC_SHA1, 20, 10, 0)),

    /** No encryption, 32-bit HMAC-SHA1 authentication only (RFC 4568). */
    NULL_HMAC_SHA1_32(new SrtpPolicy(Encryption.NULL, 0, Authentication.HMAC_SHA1, 20, 4, 0));

    private final SrtpPolicy policy;

    SrtpCryptoSuite(SrtpPolicy policy) {
        this.policy = policy;
    }

    /** {@return the immutable policy described by this suite} */
    public SrtpPolicy policy() {
        return policy;
    }

    /** {@return the required length of the master key for this suite, in bytes} */
    public int masterKeyLength() {
        return switch (policy.encryption()) {
            case AES_CTR, AES_F8, AES_GCM -> policy.encryptionKeyLength();
            case NULL -> 16;
        };
    }

    /** {@return the required length of the master salt for this suite, in bytes} */
    public int masterSaltLength() {
        return policy.isAead() ? 12 : 14;
    }

    /**
     * Resolves a suite from its wire label, accepting the canonical hyphenated form used by SDP (for
     * example {@code "AES_CM_128_HMAC_SHA1_80"}).
     *
     * @param label the suite identifier
     * @return the matching suite
     * @throws IllegalArgumentException if no suite matches the label
     */
    public static SrtpCryptoSuite fromLabel(String label) {
        return valueOf(label.trim().toUpperCase(java.util.Locale.ROOT));
    }
}
