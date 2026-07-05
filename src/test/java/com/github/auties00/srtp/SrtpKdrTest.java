package com.github.auties00.srtp;

import org.junit.jupiter.api.Test;

import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * Exercises a non-zero key-derivation rate: the session keys change as the packet index crosses each
 * {@code rate}-packet boundary, and sender and receiver must re-derive in step to keep recovering the
 * plaintext (RFC 3711 section 4.3.1).
 */
class SrtpKdrTest {
    private static final long SSRC = 0x33445566L;
    private static final long RATE = 8;
    private static final SrtpPolicy POLICY = SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80.policy();

    @Test
    void rtpRoundTripAcrossRateBoundaries() {
        var masterKey = Packets.filled(16, 0x01);
        var masterSalt = Packets.filled(14, 0x02);
        try (var sender = new SrtpContextFactory(masterKey, masterSalt, POLICY, POLICY, RATE);
             var receiver = new SrtpContextFactory(masterKey, masterSalt, POLICY, POLICY, RATE)) {
            var tx = sender.newRtpContext(SSRC);
            var rx = receiver.newRtpContext(SSRC);

            for (var sequence = 0; sequence < 40; sequence++) {   // crosses five rate boundaries
                var original = Packets.rtp(SSRC, sequence, Packets.filled(24, sequence));
                var backing = Arrays.copyOf(original, original.length + tx.protectionOverhead());
                var outbound = new SrtpPacket(backing, 0, original.length);
                assertEquals(SrtpErrorStatus.OK, tx.protect(outbound));

                var inbound = new SrtpPacket(outbound.toByteArray());
                assertEquals(SrtpErrorStatus.OK, rx.unprotect(inbound));
                assertArrayEquals(original, inbound.toByteArray());
            }
        }
    }

    @Test
    void rtcpRoundTripAcrossRateBoundaries() {
        var masterKey = Packets.filled(16, 0x03);
        var masterSalt = Packets.filled(14, 0x04);
        try (var sender = new SrtpContextFactory(masterKey, masterSalt, POLICY, POLICY, RATE);
             var receiver = new SrtpContextFactory(masterKey, masterSalt, POLICY, POLICY, RATE)) {
            var tx = sender.newRtcpContext(SSRC);
            var rx = receiver.newRtcpContext(SSRC);

            for (var i = 0; i < 40; i++) {
                var original = Packets.rtcp(SSRC, Packets.filled(28, i));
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
