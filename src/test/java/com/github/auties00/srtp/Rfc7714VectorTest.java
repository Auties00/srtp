package com.github.auties00.srtp;

import com.github.auties00.srtp.internal.SessionKeys;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.HexFormat;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * Reproduces the test vectors of RFC 7714 sections 16 and 17 byte for byte: SRTP and SRTCP encrypted with
 * AEAD_AES_128_GCM and AEAD_AES_256_GCM, and the tagging-only forms (GMAC over a clear payload, the SRTCP ones with
 * the encryption flag clear). The vectors give the session key and salt directly, so the contexts are built from
 * them rather than derived from a master key.
 */
class Rfc7714VectorTest {
    private static final HexFormat HEX = HexFormat.of();

    private static final byte[] KEY_128 = HEX.parseHex("000102030405060708090a0b0c0d0e0f");
    private static final byte[] KEY_256 = HEX.parseHex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    private static final byte[] SALT = HEX.parseHex("517569642070726f2071756f");

    private static final byte[] RTP = hex("""
            8040f17b 8041f8d3 5501a0b2 47616c6c 69612065 7374206f 6d6e6973 20646976
            69736120 696e2070 61727465 73207472 6573""");
    private static final byte[] SRTP_128 = hex("""
            8040f17b 8041f8d3 5501a0b2 f24de3a3 fb34de6c acba861c 9d7e4bca be633bd5
            0d294e6f 42a5f47a 51c7d19b 36de3adf 8833899d 7f27beb1 6a9152cf 765ee439 0cce""");
    private static final byte[] SRTP_TAGGED_128 = hex("""
            8040f17b 8041f8d3 5501a0b2 47616c6c 69612065 7374206f 6d6e6973 20646976
            69736120 696e2070 61727465 73207472 65732249 3f82d2bc e397e9d7 9e3b19aa 4216""");
    private static final byte[] SRTP_256 = hex("""
            8040f17b 8041f8d3 5501a0b2 32b1de78 a822fe12 ef9f78fa 332e33aa b1801238
            9a58e2f3 b50b2a02 76ffae0f 1ba63799 b87b7aa3 db36dfff d6b0f9bb 7878d7a7 6c13""");
    private static final byte[] SRTP_TAGGED_256 = hex("""
            8040f17b 8041f8d3 5501a0b2 47616c6c 69612065 7374206f 6d6e6973 20646976
            69736120 696e2070 61727465 73207472 6573a866 d5910f88 7463067c eefec452 15d4""");

    private static final byte[] RTCP = hex("""
            81c8000d 4d617273 4e545031 4e545032 52545020 0000042a 0000e930 4c756e61
            deadbeef deadbeef deadbeef deadbeef deadbeef""");
    private static final byte[] SRTCP_128 = hex("""
            81c8000d 4d617273 63e94885 dcdab67c a727d766 2f6b7e99 7ff5c0f7 6c06f32d
            c676a5f1 730d6fda 4ce09b46 86303ded 0bb9275b c84aa458 96cf4d2f c5abf872 45d9eade 800005d4""");
    private static final byte[] SRTCP_256 = hex("""
            81c8000d 4d617273 d50ae4d1 f5ce5d30 4ba297e4 7d470c28 2c3ece5d bffe0a50
            a2eaa5c1 110555be 8415f658 c61de047 6f1b6fad 1d1eb30c 4446839f 57ff6f6c b26ac3be 800005d4""");
    private static final byte[] SRTCP_TAGGED_128 = hex("""
            81c8000d 4d617273 4e545031 4e545032 52545020 0000042a 0000e930 4c756e61
            deadbeef deadbeef deadbeef deadbeef deadbeef 841dd968 3dd78ec9 2ae58790 125f62b3 000005d4""");
    private static final byte[] SRTCP_TAGGED_256 = hex("""
            81c8000d 4d617273 4e545031 4e545032 52545020 0000042a 0000e930 4c756e61
            deadbeef deadbeef deadbeef deadbeef deadbeef 91db4afb feee5a97 8fab4393 ed2615fe 000005d4""");

    private static final long RTP_SSRC = 0x5501a0b2L;
    private static final long RTCP_SSRC = 0x4d617273L;
    private static final int SRTCP_INDEX = 0x5d4;

    @Test
    @DisplayName("16.1.1: encrypts RTP with AEAD_AES_128_GCM")
    void encryptRtp128() {
        assertArrayEquals(SRTP_128, protectRtp(SrtpCryptoSuite.AEAD_AES_128_GCM.policy(), KEY_128));
    }

    @Test
    @DisplayName("16.1.2: decrypts RTP with AEAD_AES_128_GCM")
    void decryptRtp128() {
        assertArrayEquals(RTP, unprotectRtp(SrtpCryptoSuite.AEAD_AES_128_GCM.policy(), KEY_128, SRTP_128));
    }

    @Test
    @DisplayName("16.1.3 and 16.1.4: tags and verifies RTP with AES-128 GMAC")
    void tagRtp128() {
        assertArrayEquals(SRTP_TAGGED_128, protectRtp(gmac(16), KEY_128));
        assertArrayEquals(RTP, unprotectRtp(gmac(16), KEY_128, SRTP_TAGGED_128));
    }

    @Test
    @DisplayName("16.2.1 and 16.2.2: encrypts and decrypts RTP with AEAD_AES_256_GCM")
    void rtp256() {
        assertArrayEquals(SRTP_256, protectRtp(SrtpCryptoSuite.AEAD_AES_256_GCM.policy(), KEY_256));
        assertArrayEquals(RTP, unprotectRtp(SrtpCryptoSuite.AEAD_AES_256_GCM.policy(), KEY_256, SRTP_256));
    }

    @Test
    @DisplayName("16.2.3 and 16.2.4: tags and verifies RTP with AES-256 GMAC")
    void tagRtp256() {
        assertArrayEquals(SRTP_TAGGED_256, protectRtp(gmac(32), KEY_256));
        assertArrayEquals(RTP, unprotectRtp(gmac(32), KEY_256, SRTP_TAGGED_256));
    }

    @Test
    @DisplayName("17.1: encrypts and tags RTCP with AEAD_AES_128_GCM")
    void encryptRtcp128() {
        assertArrayEquals(SRTCP_128, protectRtcp(SrtpCryptoSuite.AEAD_AES_128_GCM.policy(), KEY_128));
        assertArrayEquals(RTCP, unprotectRtcp(SrtpCryptoSuite.AEAD_AES_128_GCM.policy(), KEY_128, SRTCP_128));
    }

    @Test
    @DisplayName("17.2: verifies and decrypts RTCP with AEAD_AES_256_GCM")
    void decryptRtcp256() {
        assertArrayEquals(RTCP, unprotectRtcp(SrtpCryptoSuite.AEAD_AES_256_GCM.policy(), KEY_256, SRTCP_256));
        assertArrayEquals(SRTCP_256, protectRtcp(SrtpCryptoSuite.AEAD_AES_256_GCM.policy(), KEY_256));
    }

    @Test
    @DisplayName("17.3: tags RTCP without encrypting it, the tag before the index word")
    void tagRtcp128() {
        assertArrayEquals(SRTCP_TAGGED_128, protectRtcp(gmac(16), KEY_128));
        assertArrayEquals(RTCP, unprotectRtcp(gmac(16), KEY_128, SRTCP_TAGGED_128));
    }

    @Test
    @DisplayName("17.4: an AEAD_AES_256_GCM receiver verifies an RTCP packet sent with the encryption flag clear")
    void verifyUnencryptedRtcp256() {
        assertArrayEquals(RTCP, unprotectRtcp(SrtpCryptoSuite.AEAD_AES_256_GCM.policy(), KEY_256, SRTCP_TAGGED_256));
    }

    @Test
    @DisplayName("17.4: a flipped bit in an RTCP packet sent with the encryption flag clear fails authentication")
    void tamperedUnencryptedRtcp() {
        var tampered = SRTCP_TAGGED_256.clone();
        tampered[20] ^= 1;
        var context = rtcpContext(SrtpCryptoSuite.AEAD_AES_256_GCM.policy(), KEY_256);
        assertEquals(SrtpErrorStatus.AUTH_FAIL, context.unprotect(new SrtpPacket(tampered)));
        var clearedFlag = SRTCP_128.clone();
        clearedFlag[clearedFlag.length - 4] &= 0x7F;
        assertEquals(SrtpErrorStatus.AUTH_FAIL,
                rtcpContext(SrtpCryptoSuite.AEAD_AES_128_GCM.policy(), KEY_128).unprotect(new SrtpPacket(clearedFlag)));
    }

    private static SrtpPolicy gmac(int keyLength) {
        return new SrtpPolicy(SrtpPolicy.Encryption.NULL, keyLength, SrtpPolicy.Authentication.AES_GCM, 0, 16, 12);
    }

    private static SrtpCryptoContext rtpContext(SrtpPolicy policy, byte[] key) {
        return new SrtpCryptoContext(RTP_SSRC, 0, policy, new SessionKeys(key.clone(), new byte[0], SALT.clone()),
                null, null, 0);
    }

    private static SrtcpCryptoContext rtcpContext(SrtpPolicy policy, byte[] key) {
        return new SrtcpCryptoContext(RTCP_SSRC, policy, new SessionKeys(key.clone(), new byte[0], SALT.clone()),
                null, null, 0);
    }

    private static byte[] protectRtp(SrtpPolicy policy, byte[] key) {
        var context = rtpContext(policy, key);
        var packet = new SrtpPacket(Arrays.copyOf(RTP, RTP.length + context.protectionOverhead()), 0, RTP.length);
        assertEquals(SrtpErrorStatus.OK, context.protect(packet));
        return packet.toByteArray();
    }

    private static byte[] unprotectRtp(SrtpPolicy policy, byte[] key, byte[] srtp) {
        var packet = new SrtpPacket(srtp.clone());
        assertEquals(SrtpErrorStatus.OK, rtpContext(policy, key).unprotect(packet));
        return packet.toByteArray();
    }

    private static byte[] protectRtcp(SrtpPolicy policy, byte[] key) {
        var context = rtcpContext(policy, key);
        context.setNextIndexForTesting(SRTCP_INDEX);
        var packet = new SrtpPacket(Arrays.copyOf(RTCP, RTCP.length + context.protectionOverhead()), 0, RTCP.length);
        assertEquals(SrtpErrorStatus.OK, context.protect(packet));
        return packet.toByteArray();
    }

    private static byte[] unprotectRtcp(SrtpPolicy policy, byte[] key, byte[] srtcp) {
        var packet = new SrtpPacket(srtcp.clone());
        assertEquals(SrtpErrorStatus.OK, rtcpContext(policy, key).unprotect(packet));
        return packet.toByteArray();
    }

    private static byte[] hex(String text) {
        return HEX.parseHex(text.replaceAll("\\s", ""));
    }
}
