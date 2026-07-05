package com.github.auties00.srtp;

import org.junit.jupiter.api.Test;

import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * Exercises the receiver-side defences: replay detection, the replay window, and authentication of tampered
 * packets.
 */
class SrtpReplayTest {
    private static final long SSRC = 0xABCDDCBAL;

    private static byte[] masterKey() {
        return Packets.filled(16, 0x0A);
    }

    private static byte[] masterSalt() {
        return Packets.filled(14, 0x0B);
    }

    @Test
    void duplicatePacketIsRejected() {
        try (var sender = factory(); var receiver = factory()) {
            var tx = sender.newRtpContext(SSRC);
            var rx = receiver.newRtpContext(SSRC);

            var protectedPacket = protect(tx, 100);
            assertEquals(SrtpErrorStatus.OK, rx.unprotect(new SrtpPacket(protectedPacket.clone())));
            assertEquals(SrtpErrorStatus.REPLAY_FAIL, rx.unprotect(new SrtpPacket(protectedPacket.clone())));
        }
    }

    @Test
    void packetOlderThanWindowIsRejected() {
        try (var sender = factory(); var receiver = factory()) {
            var tx = sender.newRtpContext(SSRC);
            var rx = receiver.newRtpContext(SSRC);

            var early = protect(tx, 100);
            var late = protect(tx, 200);

            assertEquals(SrtpErrorStatus.OK, rx.unprotect(new SrtpPacket(late)));
            assertEquals(SrtpErrorStatus.REPLAY_OLD, rx.unprotect(new SrtpPacket(early)));
        }
    }

    @Test
    void tamperedCounterModeTagFailsAuthentication() {
        assertTamperFails(SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80);
    }

    @Test
    void tamperedGaloisModeTagFailsAuthentication() {
        assertTamperFails(SrtpCryptoSuite.AEAD_AES_128_GCM);
    }

    private static void assertTamperFails(SrtpCryptoSuite suite) {
        var key = Packets.filled(suite.masterKeyLength(), 0x0A);
        var salt = Packets.filled(suite.masterSaltLength(), 0x0B);
        try (var sender = new SrtpContextFactory(key, salt, suite);
             var receiver = new SrtpContextFactory(key, salt, suite)) {
            var tx = sender.newRtpContext(SSRC);
            var rx = receiver.newRtpContext(SSRC);

            var protectedPacket = protect(tx, 100);
            protectedPacket[protectedPacket.length - 1] ^= 0x01;   // flip a bit in the tag
            assertEquals(SrtpErrorStatus.AUTH_FAIL, rx.unprotect(new SrtpPacket(protectedPacket)));
        }
    }

    private static SrtpContextFactory factory() {
        return new SrtpContextFactory(masterKey(), masterSalt(), SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80);
    }

    private static byte[] protect(SrtpCryptoContext context, int sequenceNumber) {
        var rtp = Packets.rtp(SSRC, sequenceNumber, Packets.filled(32, 0x5A));
        var packet = new SrtpPacket(Arrays.copyOf(rtp, rtp.length + context.protectionOverhead()), 0, rtp.length);
        assertEquals(SrtpErrorStatus.OK, context.protect(packet));
        return packet.toByteArray();
    }
}
