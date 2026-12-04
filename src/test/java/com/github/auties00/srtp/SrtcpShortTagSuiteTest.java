package com.github.auties00.srtp;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.assertEquals;

/// The 32-bit HMAC-SHA1 suites shorten only the SRTP tag: their SRTCP tag stays 80 bits (RFC 4568 section 6.2 table,
/// "SRTCP auth tag length 80"; RFC 5764 section 4.1.2, "RTCP auth_tag_length: 80", for `SRTP_AES128_CM_HMAC_SHA1_32`
/// and `SRTP_NULL_HMAC_SHA1_32`; RFC 6188 for `AES_256_CM_HMAC_SHA1_32`), as libsrtp protects them. A factory or
/// transformer built from such a suite must therefore append a 10-byte SRTCP tag and accept the SRTCP of a peer that
/// does.
class SrtcpShortTagSuiteTest {
    private static final long SSRC = 0x11223344L;

    private static byte[] rtcp() {
        return Packets.rtcp(SSRC, Packets.filled(24, 0x5A));
    }

    /// {@return the policy RFC 4568, RFC 5764 and RFC 6188 give the SRTCP of a 32-bit suite: its SRTP policy with an
    /// 80-bit tag}
    private static SrtpPolicy srtcpPolicy(SrtpCryptoSuite suite) {
        var policy = suite.policy();
        return new SrtpPolicy(policy.encryption(), policy.encryptionKeyLength(), policy.authentication(),
                policy.authenticationKeyLength(), 10, policy.saltLength());
    }

    @ParameterizedTest
    @EnumSource(value = SrtpCryptoSuite.class, names = {"AES_CM_128_HMAC_SHA1_32", "AES_256_CM_HMAC_SHA1_32", "NULL_HMAC_SHA1_32"})
    @DisplayName("a suite factory protects SRTCP with an 80-bit tag")
    void tagLength(SrtpCryptoSuite suite) {
        var key = Packets.filled(suite.masterKeyLength(), 0x01);
        var salt = Packets.filled(suite.masterSaltLength(), 0x02);
        try (var factory = new SrtpContextFactory(key, salt, suite)) {
            assertEquals(4 + 10, factory.rtcpProtectionOverhead());
            var plain = rtcp();
            var packet = new SrtpPacket(Arrays.copyOf(plain, plain.length + 64), 0, plain.length);
            assertEquals(SrtpErrorStatus.OK, factory.newRtcpContext(SSRC).protect(packet));
            assertEquals(plain.length + 4 + 10, packet.length(), "SRTCP index word plus an 80-bit tag");
        }
    }

    @ParameterizedTest
    @EnumSource(value = SrtpCryptoSuite.class, names = {"AES_CM_128_HMAC_SHA1_32", "AES_256_CM_HMAC_SHA1_32", "NULL_HMAC_SHA1_32"})
    @DisplayName("a suite transformer accepts the SRTCP a conforming peer protects")
    void interoperates(SrtpCryptoSuite suite) {
        var key = Packets.filled(suite.masterKeyLength(), 0x03);
        var salt = Packets.filled(suite.masterSaltLength(), 0x04);
        try (var peer = new SrtpContextFactory(key, salt, suite.policy(), srtcpPolicy(suite));
             var receiver = new SrtpTransformer(key, salt, suite)) {
            var plain = rtcp();
            var packet = new SrtpPacket(Arrays.copyOf(plain, plain.length + 64), 0, plain.length);
            assertEquals(SrtpErrorStatus.OK, peer.newRtcpContext(SSRC).protect(packet));
            var received = new SrtpPacket(packet.toByteArray());
            assertEquals(SrtpErrorStatus.OK, receiver.unprotectRtcp(received));
            assertEquals(Arrays.toString(plain), Arrays.toString(received.toByteArray()));
        }
    }
}
