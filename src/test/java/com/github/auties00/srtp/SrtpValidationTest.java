package com.github.auties00.srtp;

import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.HexFormat;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * Reproduces the wire-level test vectors of RFC 3711 (AES-CM with HMAC-SHA1) and RFC 7714 (AES-GCM), for both
 * SRTP and SRTCP, in each direction.
 */
class SrtpValidationTest {
    private static final HexFormat HEX = HexFormat.of();

    private static final byte[] MASTER_KEY = HEX.parseHex("e1f97a0d3e018be0d64fa32c06de4139");
    private static final byte[] MASTER_SALT = HEX.parseHex("0ec675ad498afeebb6960b3aabe6");

    private static final byte[] RTP_PLAINTEXT =
            HEX.parseHex("800f1234decafbadcafebabeabababababababababababababababab");
    private static final byte[] SRTP_CIPHERTEXT =
            HEX.parseHex("800f1234decafbadcafebabe4e55dc4ce79978d88ca4d215949d2402b78d6acc99ea179b8dbb");

    private static final byte[] RTCP_PLAINTEXT =
            HEX.parseHex("81c8000bcafebabeabababababababababababababababab");
    private static final byte[] SRTCP_CIPHERTEXT =
            HEX.parseHex("81c8000bcafebabe7128035be487b9bdbef89041f977a5a880000001993e08cd54d6c1230798");

    private static final byte[] MASTER_KEY_GCM = HEX.parseHex("000102030405060708090a0b0c0d0e0f");
    private static final byte[] MASTER_SALT_GCM = HEX.parseHex("a0a1a2a3a4a5a6a7a8a9aaab");
    private static final byte[] SRTP_CIPHERTEXT_GCM =
            HEX.parseHex("800f1234decafbadcafebabec5002ede04cfdd2eb91159e0880aa06ed2976826f796b201df3131a127e8a392");
    private static final byte[] SRTCP_CIPHERTEXT_GCM =
            HEX.parseHex("81c8000bcafebabec98b8b5df0392a55852b6c21ac8e7025c52c6fbea2b3b446ea31123ba88ce61e80000001");

    private static final long SSRC = 0xcafebabeL;

    @Test
    void protectRtpWithCounterMode() {
        assertProtectRtp(MASTER_KEY, MASTER_SALT, SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80,
                RTP_PLAINTEXT, SRTP_CIPHERTEXT);
    }

    @Test
    void unprotectRtpWithCounterMode() {
        assertUnprotectRtp(MASTER_KEY, MASTER_SALT, SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80,
                SRTP_CIPHERTEXT, RTP_PLAINTEXT);
    }

    @Test
    void protectRtcpWithCounterMode() {
        assertProtectRtcp(MASTER_KEY, MASTER_SALT, SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80,
                RTCP_PLAINTEXT, SRTCP_CIPHERTEXT);
    }

    @Test
    void unprotectRtcpWithCounterMode() {
        assertUnprotectRtcp(MASTER_KEY, MASTER_SALT, SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80,
                SRTCP_CIPHERTEXT, RTCP_PLAINTEXT);
    }

    @Test
    void protectRtpWithGaloisMode() {
        assertProtectRtp(MASTER_KEY_GCM, MASTER_SALT_GCM, SrtpCryptoSuite.AEAD_AES_128_GCM,
                RTP_PLAINTEXT, SRTP_CIPHERTEXT_GCM);
    }

    @Test
    void unprotectRtpWithGaloisMode() {
        assertUnprotectRtp(MASTER_KEY_GCM, MASTER_SALT_GCM, SrtpCryptoSuite.AEAD_AES_128_GCM,
                SRTP_CIPHERTEXT_GCM, RTP_PLAINTEXT);
    }

    @Test
    void protectRtcpWithGaloisMode() {
        assertProtectRtcp(MASTER_KEY_GCM, MASTER_SALT_GCM, SrtpCryptoSuite.AEAD_AES_128_GCM,
                RTCP_PLAINTEXT, SRTCP_CIPHERTEXT_GCM);
    }

    @Test
    void unprotectRtcpWithGaloisMode() {
        assertUnprotectRtcp(MASTER_KEY_GCM, MASTER_SALT_GCM, SrtpCryptoSuite.AEAD_AES_128_GCM,
                SRTCP_CIPHERTEXT_GCM, RTCP_PLAINTEXT);
    }

    private static void assertProtectRtp(byte[] key, byte[] salt, SrtpCryptoSuite suite,
                                         byte[] plaintext, byte[] expected) {
        try (var factory = new SrtpContextFactory(key, salt, suite)) {
            var context = factory.newRtpContext(SSRC);
            var packet = sized(plaintext, context.protectionOverhead());
            assertEquals(SrtpErrorStatus.OK, context.protect(packet));
            assertArrayEquals(expected, packet.toByteArray());
        }
    }

    private static void assertUnprotectRtp(byte[] key, byte[] salt, SrtpCryptoSuite suite,
                                           byte[] ciphertext, byte[] expected) {
        try (var factory = new SrtpContextFactory(key, salt, suite)) {
            var context = factory.newRtpContext(SSRC);
            var packet = new SrtpPacket(ciphertext.clone());
            assertEquals(SrtpErrorStatus.OK, context.unprotect(packet));
            assertArrayEquals(expected, packet.toByteArray());
        }
    }

    private static void assertProtectRtcp(byte[] key, byte[] salt, SrtpCryptoSuite suite,
                                          byte[] plaintext, byte[] expected) {
        try (var factory = new SrtpContextFactory(key, salt, suite)) {
            var context = factory.newRtcpContext(SSRC);
            // the vectors carry SRTCP index 1
            context.setNextIndexForTesting(1);
            var packet = sized(plaintext, context.protectionOverhead());
            assertEquals(SrtpErrorStatus.OK, context.protect(packet));
            assertArrayEquals(expected, packet.toByteArray());
        }
    }

    private static void assertUnprotectRtcp(byte[] key, byte[] salt, SrtpCryptoSuite suite,
                                            byte[] ciphertext, byte[] expected) {
        try (var factory = new SrtpContextFactory(key, salt, suite)) {
            var context = factory.newRtcpContext(SSRC);
            var packet = new SrtpPacket(ciphertext.clone());
            assertEquals(SrtpErrorStatus.OK, context.unprotect(packet));
            assertArrayEquals(expected, packet.toByteArray());
        }
    }

    private static SrtpPacket sized(byte[] data, int overhead) {
        return new SrtpPacket(Arrays.copyOf(data, data.length + overhead), 0, data.length);
    }
}
