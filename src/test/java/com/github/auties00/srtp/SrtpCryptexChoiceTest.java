package com.github.auties00.srtp;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * Checks the per-packet choice of RFC 9335 sections 4, 5.1 and 5.2: a receiver that negotiated cryptex still accepts
 * packets its peer protected without it, telling them apart by the extension profile, and a sender never applies
 * cryptex to a header extension that is not of RFC 8285.
 */
class SrtpCryptexChoiceTest {
    private static final long SSRC = 0x600DF00DL;

    @ParameterizedTest
    @EnumSource(value = SrtpCryptoSuite.class, names = {"AES_CM_128_HMAC_SHA1_80", "AEAD_AES_128_GCM", "AEAD_AES_256_GCM"})
    @DisplayName("a cryptex receiver accepts plain SRTP packets with an extension, with CSRCs only, and with neither")
    void acceptsPlainSrtp(SrtpCryptoSuite suite) {
        var key = Packets.filled(suite.masterKeyLength(), 5);
        var salt = Packets.filled(suite.masterSaltLength(), 6);
        try (var plainSender = new SrtpContextFactory(key, salt, suite);
             var cryptexReceiver = new SrtpContextFactory(key, salt, suite.policy().withCryptex(true), suite.policy())) {
            var tx = plainSender.newRtpContext(SSRC);
            var rx = cryptexReceiver.newRtpContext(SSRC);
            var sequence = 1;
            for (var csrcs = 0; csrcs < 3; csrcs++) {
                for (var withExtension : new boolean[]{false, true}) {
                    // rtpWithHeader adds an extension on odd sequence numbers
                    var seq = withExtension ? (sequence | 1) : (sequence & ~1) + 2;
                    sequence = seq + 1;
                    var plain = SrtpByteBufferTest.rtpWithHeader(SSRC, seq, Packets.filled(33, seq), csrcs);
                    var packet = new SrtpPacket(Arrays.copyOf(plain, plain.length + tx.protectionOverhead()), 0, plain.length);
                    assertEquals(SrtpErrorStatus.OK, tx.protect(packet));
                    var inbound = new SrtpPacket(packet.toByteArray());
                    assertEquals(SrtpErrorStatus.OK, rx.unprotect(inbound), "csrcs=" + csrcs + " extension=" + withExtension);
                    assertArrayEquals(plain, inbound.toByteArray());
                }
            }
        }
    }

    @ParameterizedTest
    @EnumSource(value = SrtpCryptoSuite.class, names = {"AES_CM_128_HMAC_SHA1_80", "AEAD_AES_128_GCM"})
    @DisplayName("a cryptex sender protects a packet whose extension is not of RFC 8285 as plain SRTP")
    void foreignProfileIsNotCryptex(SrtpCryptoSuite suite) {
        var key = Packets.filled(suite.masterKeyLength(), 5);
        var salt = Packets.filled(suite.masterSaltLength(), 6);
        try (var cryptex = new SrtpContextFactory(key, salt, suite.policy().withCryptex(true), suite.policy());
             var plainSide = new SrtpContextFactory(key, salt, suite)) {
            var tx = cryptex.newRtpContext(SSRC);
            var plain = SrtpByteBufferTest.rtpWithHeader(SSRC, 11, Packets.filled(20, 1), 1);
            // replace the 0xBEDE profile with an application-defined one
            plain[16] = 0x12;
            plain[17] = 0x34;
            var packet = new SrtpPacket(Arrays.copyOf(plain, plain.length + tx.protectionOverhead()), 0, plain.length);
            assertEquals(SrtpErrorStatus.OK, tx.protect(packet));
            var wire = packet.toByteArray();
            // the CSRC and the extension stay in the clear, untouched
            assertArrayEquals(Arrays.copyOfRange(plain, 0, 24), Arrays.copyOfRange(wire, 0, 24));
            var inbound = new SrtpPacket(wire);
            assertEquals(SrtpErrorStatus.OK, plainSide.newRtpContext(SSRC).unprotect(inbound));
            assertArrayEquals(plain, inbound.toByteArray());
        }
    }
}
