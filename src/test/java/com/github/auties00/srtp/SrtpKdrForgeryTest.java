package com.github.auties00.srtp;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Checks that, with a non-zero key-derivation rate, packets that fail authentication cannot make a receiver derive
 * session keys over and over: an interval is derived once and cached, the committed interval moves only with an
 * authentic packet, and packets for unknown sources reuse the transformer's spare context.
 */
class SrtpKdrForgeryTest {
    private static final long SSRC = 0x0A0B0C0DL;
    private static final long RATE = 1L << 14;

    private static SrtpContextFactory factory(SrtpCryptoSuite suite) {
        return new SrtpContextFactory(Packets.filled(suite.masterKeyLength(), 7),
                Packets.filled(suite.masterSaltLength(), 9), suite.policy(), suite.policy(), RATE);
    }

    private static byte[] protect(SrtpCryptoContext sender, long ssrc, int sequence) {
        var plain = Packets.rtp(ssrc, sequence, Packets.filled(40, sequence));
        var packet = new SrtpPacket(Arrays.copyOf(plain, plain.length + sender.protectionOverhead()), 0, plain.length);
        assertEquals(SrtpErrorStatus.OK, sender.protect(packet));
        return packet.toByteArray();
    }

    /** A packet with a well-formed header and a random-looking body and tag, as an off-path sender forges it. */
    private static byte[] forge(long ssrc, int sequence) {
        var packet = Packets.rtp(ssrc, sequence, Packets.filled(40 + 16, sequence * 31));
        return packet;
    }

    @ParameterizedTest
    @EnumSource(value = SrtpCryptoSuite.class, names = {"AES_CM_128_HMAC_SHA1_80", "AEAD_AES_128_GCM"})
    @DisplayName("forged RTP packets in other intervals derive each interval once and leave the genuine stream alone")
    void forgedRtpIntervals(SrtpCryptoSuite suite) {
        try (var senderFactory = factory(suite); var receiverFactory = factory(suite)) {
            var sender = senderFactory.newRtpContext(SSRC);
            var receiver = receiverFactory.newRtpContext(SSRC);
            assertEquals(SrtpErrorStatus.OK, receiver.unprotect(new SrtpPacket(protect(sender, SSRC, 11))));
            var before = receiver.derivations;
            for (var round = 0; round < 50; round++) {
                // 20011 guesses into the next interval, 11 + 64 + round stays in the committed one
                assertEquals(SrtpErrorStatus.AUTH_FAIL, receiver.unprotect(new SrtpPacket(forge(SSRC, 20011))));
                var genuine = protect(sender, SSRC, 12 + round);
                assertEquals(SrtpErrorStatus.OK, receiver.unprotect(new SrtpPacket(genuine)));
            }
            assertTrue(receiver.derivations - before <= 1,
                    receiver.derivations - before + " derivations for 50 forged packets");
        }
    }

    @Test
    @DisplayName("a genuine stream crossing intervals derives each once, whatever forged packets come between")
    void genuineCrossingWithForgeries() {
        var suite = SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80;
        try (var senderFactory = factory(suite); var receiverFactory = factory(suite)) {
            var sender = senderFactory.newRtpContext(SSRC);
            var receiver = receiverFactory.newRtpContext(SSRC);
            // three intervals of a stream, a forged packet two intervals ahead after every genuine one
            for (var sequence = 0; sequence < 3 * (int) RATE; sequence += 97) {
                var plain = Packets.rtp(SSRC, sequence, Packets.filled(40, sequence));
                var genuine = protect(sender, SSRC, sequence);
                var inbound = new SrtpPacket(genuine);
                assertEquals(SrtpErrorStatus.OK, receiver.unprotect(inbound));
                assertArrayEquals(plain, inbound.toByteArray());
                receiver.unprotect(new SrtpPacket(forge(SSRC, (sequence + 2 * (int) RATE) & 0xFFFF)));
            }
            // the stream reaches intervals 1 and 2; the forged ones reach 2, 3 and 4 and are cached once each
            assertTrue(receiver.derivations <= 4, receiver.derivations + " derivations");
        }
    }

    @Test
    @DisplayName("forged packets in far intervals never evict the interval next to the committed one")
    void farForgeriesKeepNextInterval() {
        var suite = SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80;
        var rate = 256L;
        try (var senderFactory = new SrtpContextFactory(Packets.filled(16, 7), Packets.filled(14, 9),
                suite.policy(), suite.policy(), rate);
             var receiverFactory = new SrtpContextFactory(Packets.filled(16, 7), Packets.filled(14, 9),
                     suite.policy(), suite.policy(), rate)) {
            var sender = senderFactory.newRtpContext(SSRC);
            var receiver = receiverFactory.newRtpContext(SSRC);
            assertEquals(SrtpErrorStatus.OK, receiver.unprotect(new SrtpPacket(protect(sender, SSRC, 11))));
            assertEquals(SrtpErrorStatus.AUTH_FAIL, receiver.unprotect(new SrtpPacket(forge(SSRC, 300))));
            for (var interval = 2; interval < 60; interval++) {
                assertEquals(SrtpErrorStatus.AUTH_FAIL,
                        receiver.unprotect(new SrtpPacket(forge(SSRC, interval * (int) rate + 1))));
            }
            var before = receiver.derivations;
            for (var sequence = 12; sequence < 300; sequence++) {
                assertEquals(SrtpErrorStatus.OK, receiver.unprotect(new SrtpPacket(protect(sender, SSRC, sequence))));
            }
            assertEquals(before, receiver.derivations, "the genuine stream derived an interval again");
        }
    }

    @Test
    @DisplayName("forged SRTCP packets in the next interval derive it once and leave the genuine stream alone")
    void forgedRtcpIntervals() {
        var suite = SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80;
        try (var senderFactory = factory(suite); var receiverFactory = factory(suite)) {
            var sender = senderFactory.newRtcpContext(SSRC);
            var receiver = receiverFactory.newRtcpContext(SSRC);
            var forged = (byte[]) null;
            for (var round = 0; round < 50; round++) {
                var plain = Packets.rtcp(SSRC, Packets.filled(28, round));
                var packet = new SrtpPacket(Arrays.copyOf(plain, plain.length + sender.protectionOverhead()), 0,
                        plain.length);
                assertEquals(SrtpErrorStatus.OK, sender.protect(packet));
                var genuine = packet.toByteArray();
                assertEquals(SrtpErrorStatus.OK, receiver.unprotect(new SrtpPacket(genuine.clone())));
                // the same packet with its index word moved into the next interval and its tag left stale
                forged = genuine.clone();
                var indexOffset = forged.length - 10 - 4;
                var indexWord = 0x80000000 | (int) RATE + 5;
                forged[indexOffset] = (byte) (indexWord >>> 24);
                forged[indexOffset + 1] = (byte) (indexWord >>> 16);
                forged[indexOffset + 2] = (byte) (indexWord >>> 8);
                forged[indexOffset + 3] = (byte) indexWord;
                assertEquals(SrtpErrorStatus.AUTH_FAIL, receiver.unprotect(new SrtpPacket(forged)));
            }
            assertTrue(receiver.derivations <= 1, receiver.derivations + " derivations for 50 forged packets");
        }
    }

    @Test
    @DisplayName("forged packets with fresh sources reuse the spare context when a key-derivation rate is set")
    void forgedFreshSourcesWithRate() {
        var suite = SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80;
        try (var senderFactory = factory(suite); var receiver = new SrtpTransformer(factory(suite))) {
            var sender = senderFactory.newRtpContext(SSRC);
            assertEquals(SrtpErrorStatus.OK, receiver.unprotectRtp(new SrtpPacket(protect(sender, SSRC, 1))));
            var created = receiver.factory().contextsCreated;
            for (var source = 1; source <= 100; source++) {
                assertEquals(SrtpErrorStatus.AUTH_FAIL,
                        receiver.unprotectRtp(new SrtpPacket(forge(SSRC + source, 20000 + source))));
            }
            assertTrue(receiver.factory().contextsCreated - created <= 1,
                    receiver.factory().contextsCreated - created + " contexts for 100 forged sources");
            assertEquals(1, receiver.sourceCount());
            // a genuine new source still authenticates through the rebound spare, in a later interval
            var other = senderFactory.newRtpContext(SSRC + 1000);
            var plain = Packets.rtp(SSRC + 1000, 30000, Packets.filled(40, 30000));
            var inbound = new SrtpPacket(protect(other, SSRC + 1000, 30000));
            assertEquals(SrtpErrorStatus.OK, receiver.unprotectRtp(inbound));
            assertArrayEquals(plain, inbound.toByteArray());
            assertEquals(2, receiver.sourceCount());
        }
    }
}
