package com.github.auties00.srtp;

import org.junit.jupiter.api.Test;

import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * Exercises the GCM authentication-only policy (Encryption.NULL + Authentication.AES_GCM): the payload is
 * left in the clear but the whole packet is covered by a GMAC tag.
 */
class SrtpGmacTest {
    private static final long SSRC = 0x1A2B3C4DL;

    private static final SrtpPolicy POLICY = new SrtpPolicy(
            SrtpPolicy.Encryption.NULL, 16, SrtpPolicy.Authentication.AES_GCM, 0, 16, 12);

    private static byte[] masterKey() {
        return Packets.filled(16, 0x11);
    }

    private static byte[] masterSalt() {
        return Packets.filled(12, 0x22);
    }

    @Test
    void rtpAuthOnlyRoundTripLeavesPayloadInTheClear() {
        try (var sender = new SrtpContextFactory(masterKey(), masterSalt(), POLICY, POLICY);
             var receiver = new SrtpContextFactory(masterKey(), masterSalt(), POLICY, POLICY)) {
            var tx = sender.newRtpContext(SSRC);
            var rx = receiver.newRtpContext(SSRC);

            var original = Packets.rtp(SSRC, 2000, Packets.filled(40, 0x5A));
            var backing = Arrays.copyOf(original, original.length + tx.protectionOverhead());
            var packet = new SrtpPacket(backing, 0, original.length);

            assertEquals(SrtpErrorStatus.OK, tx.protect(packet));
            assertEquals(original.length + 16, packet.length());
            // the original packet, payload included, is untouched: only a tag was appended
            assertArrayEquals(original, Arrays.copyOfRange(packet.buffer(), 0, original.length));

            var received = new SrtpPacket(packet.toByteArray());
            assertEquals(SrtpErrorStatus.OK, rx.unprotect(received));
            assertArrayEquals(original, received.toByteArray());
        }
    }

    @Test
    void rtpAuthOnlyDetectsTamperedPayload() {
        try (var sender = new SrtpContextFactory(masterKey(), masterSalt(), POLICY, POLICY);
             var receiver = new SrtpContextFactory(masterKey(), masterSalt(), POLICY, POLICY)) {
            var tx = sender.newRtpContext(SSRC);
            var rx = receiver.newRtpContext(SSRC);

            var original = Packets.rtp(SSRC, 2000, Packets.filled(40, 0x5A));
            var backing = Arrays.copyOf(original, original.length + tx.protectionOverhead());
            var packet = new SrtpPacket(backing, 0, original.length);
            assertEquals(SrtpErrorStatus.OK, tx.protect(packet));

            var wire = packet.toByteArray();
            wire[20] ^= 0x01;                       // flip a cleartext payload byte
            assertEquals(SrtpErrorStatus.AUTH_FAIL, rx.unprotect(new SrtpPacket(wire)));
        }
    }

    @Test
    void rtcpAuthOnlyRoundTrip() {
        try (var sender = new SrtpContextFactory(masterKey(), masterSalt(), POLICY, POLICY);
             var receiver = new SrtpContextFactory(masterKey(), masterSalt(), POLICY, POLICY)) {
            var tx = sender.newRtcpContext(SSRC);
            var rx = receiver.newRtcpContext(SSRC);

            var original = Packets.rtcp(SSRC, Packets.filled(40, 0x66));
            var backing = Arrays.copyOf(original, original.length + tx.protectionOverhead());
            var packet = new SrtpPacket(backing, 0, original.length);

            assertEquals(SrtpErrorStatus.OK, tx.protect(packet));
            assertEquals(original.length + 16 + 4, packet.length());

            var received = new SrtpPacket(packet.toByteArray());
            assertEquals(SrtpErrorStatus.OK, rx.unprotect(received));
            assertArrayEquals(original, received.toByteArray());
        }
    }
}
