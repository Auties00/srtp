package com.github.auties00.srtp;

import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.Random;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

/**
 * Round-trips SRTP and SRTCP under an AES-f8 + HMAC-SHA1 policy, confirming the payload is actually encrypted
 * and recovered exactly.
 */
class SrtpF8Test {
    private static final long SSRC = 0x0F080F08L;
    private static final SrtpPolicy POLICY = new SrtpPolicy(
            SrtpPolicy.Encryption.AES_F8, 16, SrtpPolicy.Authentication.HMAC_SHA1, 20, 10, 14);

    @Test
    void rtpRoundTrip() {
        var masterKey = Packets.filled(16, 0x77);
        var masterSalt = Packets.filled(14, 0x88);
        try (var sender = new SrtpContextFactory(masterKey, masterSalt, POLICY, POLICY);
             var receiver = new SrtpContextFactory(masterKey, masterSalt, POLICY, POLICY)) {
            var tx = sender.newRtpContext(SSRC);
            var rx = receiver.newRtpContext(SSRC);
            var random = new Random(7);

            for (var i = 0; i < 20; i++) {
                var payload = new byte[20 + random.nextInt(30)];
                random.nextBytes(payload);
                var original = Packets.rtp(SSRC, 3000 + i, payload);
                var backing = Arrays.copyOf(original, original.length + tx.protectionOverhead());
                var outbound = new SrtpPacket(backing, 0, original.length);

                assertEquals(SrtpErrorStatus.OK, tx.protect(outbound));
                assertFalse(Arrays.equals(original, Arrays.copyOfRange(outbound.buffer(), 0, original.length)),
                        "the payload must be encrypted");

                var inbound = new SrtpPacket(outbound.toByteArray());
                assertEquals(SrtpErrorStatus.OK, rx.unprotect(inbound));
                assertArrayEquals(original, inbound.toByteArray());
            }
        }
    }

    @Test
    void rtcpRoundTrip() {
        var masterKey = Packets.filled(16, 0x99);
        var masterSalt = Packets.filled(14, 0xAA);
        try (var sender = new SrtpContextFactory(masterKey, masterSalt, POLICY, POLICY);
             var receiver = new SrtpContextFactory(masterKey, masterSalt, POLICY, POLICY)) {
            var tx = sender.newRtcpContext(SSRC);
            var rx = receiver.newRtcpContext(SSRC);
            var random = new Random(8);

            for (var i = 0; i < 20; i++) {
                var payload = new byte[24 + 4 * random.nextInt(8)];
                random.nextBytes(payload);
                var original = Packets.rtcp(SSRC, payload);
                var backing = Arrays.copyOf(original, original.length + tx.protectionOverhead());
                var outbound = new SrtpPacket(backing, 0, original.length);

                assertEquals(SrtpErrorStatus.OK, tx.protect(outbound));

                var inbound = new SrtpPacket(outbound.toByteArray());
                assertEquals(SrtpErrorStatus.OK, rx.unprotect(inbound));
                assertArrayEquals(original, inbound.toByteArray());
            }
        }
    }
}
