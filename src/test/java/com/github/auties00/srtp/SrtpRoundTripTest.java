package com.github.auties00.srtp;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.util.Arrays;
import java.util.Random;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Checks that, for every crypto suite, protecting then unprotecting a stream of packets recovers the
 * originals exactly, across both SRTP and SRTCP.
 */
class SrtpRoundTripTest {
    private static final long SSRC = 0x11223344L;
    private static final int PACKETS = 50;

    @ParameterizedTest
    @EnumSource(SrtpCryptoSuite.class)
    void rtpRoundTrip(SrtpCryptoSuite suite) {
        var masterKey = Packets.filled(suite.masterKeyLength(), 0x11);
        var masterSalt = Packets.filled(suite.masterSaltLength(), 0x22);
        try (var sender = new SrtpContextFactory(masterKey, masterSalt, suite);
             var receiver = new SrtpContextFactory(masterKey, masterSalt, suite)) {
            var tx = sender.newRtpContext(SSRC);
            var rx = receiver.newRtpContext(SSRC);
            var random = new Random(1);

            for (var i = 0; i < PACKETS; i++) {
                var payload = new byte[20 + random.nextInt(40)];
                random.nextBytes(payload);
                var original = Packets.rtp(SSRC, 1000 + i, payload);

                var backing = Arrays.copyOf(original, original.length + tx.protectionOverhead());
                var outbound = new SrtpPacket(backing, 0, original.length);
                assertEquals(SrtpErrorStatus.OK, tx.protect(outbound));
                assertTrue(outbound.length() > original.length, "protection must append a tag");

                var inbound = new SrtpPacket(outbound.toByteArray());
                assertEquals(SrtpErrorStatus.OK, rx.unprotect(inbound));
                assertArrayEquals(original, inbound.toByteArray());
            }
        }
    }

    @ParameterizedTest
    @EnumSource(SrtpCryptoSuite.class)
    void rtcpRoundTrip(SrtpCryptoSuite suite) {
        var masterKey = Packets.filled(suite.masterKeyLength(), 0x33);
        var masterSalt = Packets.filled(suite.masterSaltLength(), 0x44);
        try (var sender = new SrtpContextFactory(masterKey, masterSalt, suite);
             var receiver = new SrtpContextFactory(masterKey, masterSalt, suite)) {
            var tx = sender.newRtcpContext(SSRC);
            var rx = receiver.newRtcpContext(SSRC);
            var random = new Random(2);

            for (var i = 0; i < PACKETS; i++) {
                var payload = new byte[24 + 4 * random.nextInt(10)];
                random.nextBytes(payload);
                var original = Packets.rtcp(SSRC, payload);

                var backing = Arrays.copyOf(original, original.length + tx.protectionOverhead());
                var outbound = new SrtpPacket(backing, 0, original.length);
                assertEquals(SrtpErrorStatus.OK, tx.protect(outbound));
                assertTrue(outbound.length() > original.length, "protection must append index and tag");

                var inbound = new SrtpPacket(outbound.toByteArray());
                assertEquals(SrtpErrorStatus.OK, rx.unprotect(inbound));
                assertArrayEquals(original, inbound.toByteArray());
            }
        }
    }
}
