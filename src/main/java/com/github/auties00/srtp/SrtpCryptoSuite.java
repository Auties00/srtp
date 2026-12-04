package com.github.auties00.srtp;

import com.github.auties00.srtp.SrtpPolicy.Authentication;
import com.github.auties00.srtp.SrtpPolicy.Encryption;

/**
 * The standard SRTP crypto suites, as negotiated by SDES (RFC 4568), DTLS-SRTP (RFC 5764) and the AES-GCM
 * profiles (RFC 7714). The enum constant names match the identifiers used on the wire, so a suite negotiated
 * as a string can be resolved with {@link #valueOf(String)} or {@link #fromLabel(String)}.
 *
 * <p>Each suite maps to an immutable {@link SrtpPolicy} for SRTP through {@link #policy()} and one for SRTCP
 * through {@link #srtcpPolicy()}. The two differ only for the 32-bit HMAC-SHA1 suites, which shorten the SRTP tag
 * but keep an 80-bit SRTCP tag.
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

    /** The SRTCP authentication tag length of the HMAC-SHA1 suites, in bytes. */
    private static final int SRTCP_HMAC_SHA1_TAG_LENGTH = 10;

    private final SrtpPolicy policy;
    private final SrtpPolicy srtcpPolicy;

    SrtpCryptoSuite(SrtpPolicy policy) {
        this.policy = policy;
        this.srtcpPolicy = policy.authentication() == Authentication.HMAC_SHA1
                && policy.authenticationTagLength() < SRTCP_HMAC_SHA1_TAG_LENGTH
                ? new SrtpPolicy(policy.encryption(), policy.encryptionKeyLength(), policy.authentication(),
                        policy.authenticationKeyLength(), SRTCP_HMAC_SHA1_TAG_LENGTH, policy.saltLength())
                : policy;
    }

    /** {@return the immutable policy this suite gives SRTP} */
    public SrtpPolicy policy() {
        return policy;
    }

    /**
     * {@return the immutable policy this suite gives SRTCP}
     *
     * <p>This is {@link #policy()}, except for the 32-bit HMAC-SHA1 suites, whose definitions authenticate SRTCP
     * with an 80-bit tag (RFC 4568 section 6.2, RFC 5764 section 4.1.2, RFC 6188).
     */
    public SrtpPolicy srtcpPolicy() {
        return srtcpPolicy;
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
