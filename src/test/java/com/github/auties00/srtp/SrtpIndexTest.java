package com.github.auties00.srtp;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.Random;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;

/**
 * Probes the packet index and replay state of RFC 3711 section 3.3 against reordering across a rollover, forged first
 * packets, unsigned rollover counters, index exhaustion, send-side replay protection and malformed input.
 */
class SrtpIndexTest {
    private static final long SSRC = 0x01020304L;
    private static final SrtpCryptoSuite SUITE = SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80;
    private static final byte[] KEY = Packets.filled(16, 0x41);
    private static final byte[] SALT = Packets.filled(14, 0x42);

    @Test
    @DisplayName("keeps decrypting after a packet from before a sequence wrap arrives late")
    void lateRolloverPacket() {
        try (var factory = factory()) {
            var tx = factory.newRtpContext(SSRC);
            var rx = factory.newRtpContext(SSRC);
            var beforeWrap = protect(tx, 65534);
            var last = protect(tx, 65535);
            var afterWrap = protect(tx, 0);
            var next = protect(tx, 1);
            assertEquals(SrtpErrorStatus.OK, unprotect(rx, beforeWrap));
            assertEquals(SrtpErrorStatus.OK, unprotect(rx, afterWrap));
            // the last packet of rollover 0 arrives after the first of rollover 1
            assertEquals(SrtpErrorStatus.OK, unprotect(rx, last));
            assertEquals(1, rx.rolloverCounter());
            assertEquals(SrtpErrorStatus.OK, unprotect(rx, next));
            assertEquals(SrtpErrorStatus.REPLAY_FAIL, unprotect(rx, last));
        }
    }

    @Test
    @DisplayName("decrypts a long stream delivered with random reordering and duplicates across several wraps")
    void shuffledStream() {
        try (var factory = factory()) {
            var tx = factory.newRtpContext(SSRC);
            var rx = factory.newRtpContext(SSRC);
            var random = new Random(3);
            var packets = new ArrayList<byte[]>();
            for (var i = 0; i < 200_000; i++) {
                packets.add(protect(tx, (60_000 + i) & 0xFFFF));
            }
            var delivered = new HashSet<Integer>();
            var accepted = 0;
            for (var start = 0; start < packets.size(); start += 32) {
                var window = new ArrayList<Integer>();
                for (var i = start; i < Math.min(start + 32, packets.size()); i++) {
                    window.add(i);
                    if (random.nextInt(50) == 0) {
                        window.add(i);
                    }
                }
                Collections.shuffle(window, random);
                for (var i : window) {
                    var status = unprotect(rx, packets.get(i));
                    if (delivered.add(i)) {
                        assertEquals(SrtpErrorStatus.OK, status, "packet " + i);
                        accepted++;
                    } else {
                        assertEquals(SrtpErrorStatus.REPLAY_FAIL, status, "duplicate " + i);
                    }
                }
            }
            assertEquals(packets.size(), accepted);
            assertEquals((60_000L + packets.size() - 1) >>> 16, rx.rolloverCounter());
        }
    }

    @Test
    @DisplayName("a forged first packet does not fix the receiver's sequence state")
    void forgedFirstPacket() {
        try (var factory = factory()) {
            var tx = factory.newRtpContext(SSRC);
            var rx = factory.newRtpContext(SSRC);
            var forged = Packets.rtp(SSRC, 40_000, Packets.filled(30, 7));
            forged = Arrays.copyOf(forged, forged.length + 10);
            assertEquals(SrtpErrorStatus.AUTH_FAIL, unprotect(rx, forged));
            // with the forgery's 40000 as the reference, 5 would be guessed in the next rollover and fail
            assertEquals(SrtpErrorStatus.OK, unprotect(rx, protect(tx, 5)));
            assertEquals(0, rx.rolloverCounter());
        }
    }

    @Test
    @DisplayName("handles rollover counters above 2^31 and refuses to protect past the last index")
    void unsignedRolloverAndExhaustion() {
        try (var factory = factory()) {
            var tx = factory.newRtpContext(SSRC, 0x80000000);
            var rx = factory.newRtpContext(SSRC, 0x80000000);
            assertEquals(SrtpErrorStatus.OK, unprotect(rx, protect(tx, 65535)));
            assertEquals(SrtpErrorStatus.OK, unprotect(rx, protect(tx, 0)));
            assertEquals(0x80000001L, rx.rolloverCounter());

            var last = factory.newRtpContext(SSRC, -1);
            assertEquals(SrtpErrorStatus.OK, status(last, 65535));
            assertEquals(SrtpErrorStatus.KEY_EXPIRED, status(last, 0));
            var lastRx = factory.newRtpContext(SSRC, -1);
            var lastTx = factory.newRtpContext(SSRC, -1);
            assertEquals(SrtpErrorStatus.OK, unprotect(lastRx, protect(lastTx, 65535)));
            assertEquals(0xFFFFFFFFL, lastRx.rolloverCounter());
        }
    }

    @Test
    @DisplayName("a receiver at rollover zero drops a packet that would belong to rollover -1")
    void noRolloverBeforeZero() {
        try (var factory = factory()) {
            var rx = factory.newRtpContext(SSRC);
            var tx = factory.newRtpContext(SSRC);
            assertEquals(SrtpErrorStatus.OK, unprotect(rx, protect(tx, 10)));
            var other = factory.newRtpContext(SSRC);
            assertEquals(SrtpErrorStatus.REPLAY_OLD, unprotect(rx, protect(other, 65_000)));
        }
    }

    @Test
    @DisplayName("send replay protection refuses an index already protected and allows it when turned off")
    void sendReplayProtection() {
        var strict = SUITE.policy();
        var lenient = SUITE.policy().withReplayProtection(false, true);
        try (var factory = new SrtpContextFactory(KEY, SALT, strict, strict);
             var lenientFactory = new SrtpContextFactory(KEY, SALT, lenient, lenient)) {
            var tx = factory.newRtpContext(SSRC);
            assertEquals(SrtpErrorStatus.OK, status(tx, 100));
            assertEquals(SrtpErrorStatus.OK, status(tx, 102));
            assertEquals(SrtpErrorStatus.REPLAY_FAIL, status(tx, 100));
            assertEquals(SrtpErrorStatus.OK, status(tx, 101));
            assertEquals(SrtpErrorStatus.REPLAY_OLD, status(tx, 30));

            var resend = lenientFactory.newRtpContext(SSRC);
            var first = protect(resend, 100);
            var again = protect(resend, 100);
            assertArrayEquals(first, again);
        }
    }

    @ParameterizedTest
    @EnumSource(SrtpCryptoSuite.class)
    @DisplayName("without send replay protection, protecting the same packet twice in a row yields the same bytes")
    void repeatedProtection(SrtpCryptoSuite suite) {
        var policy = suite.policy().withReplayProtection(false, true);
        try (var factory = new SrtpContextFactory(Packets.filled(suite.masterKeyLength(), 1),
                Packets.filled(suite.masterSaltLength(), 2), policy, policy)) {
            var tx = factory.newRtpContext(SSRC);
            var rtcp = factory.newRtcpContext(SSRC);
            var first = protect(tx, 500);
            assertArrayEquals(first, protect(tx, 500));
            assertArrayEquals(first, protect(tx, 500));
            var report = Packets.rtcp(SSRC, Packets.filled(8, 1));
            var packet = new SrtpPacket(Arrays.copyOf(report, report.length + 20), 0, report.length);
            assertEquals(SrtpErrorStatus.OK, rtcp.protect(packet));
        }
    }

    @Test
    @DisplayName("a receiver without replay protection accepts old and repeated packets without corrupting its state")
    void receiveWithoutReplayProtection() {
        var policy = SUITE.policy().withReplayProtection(true, false);
        try (var factory = new SrtpContextFactory(KEY, SALT, policy, policy)) {
            var tx = factory.newRtpContext(SSRC);
            var rx = factory.newRtpContext(SSRC);
            var old = protect(tx, 1);
            for (var seq = 2; seq < 300; seq++) {
                assertEquals(SrtpErrorStatus.OK, unprotect(rx, protect(tx, seq)));
            }
            assertEquals(SrtpErrorStatus.OK, unprotect(rx, old));
            assertEquals(SrtpErrorStatus.OK, unprotect(rx, old));
            assertEquals(SrtpErrorStatus.OK, unprotect(rx, protect(tx, 300)));
        }
    }

    @Test
    @DisplayName("SRTCP refuses to protect once its 31-bit index is used up")
    void srtcpExhaustion() {
        try (var factory = factory()) {
            var tx = factory.newRtcpContext(SSRC);
            tx.setNextIndexForTesting(0x7FFFFFFF);
            var rtcp = Packets.rtcp(SSRC, Packets.filled(8, 1));
            var rx = factory.newRtcpContext(SSRC);
            var packet = new SrtpPacket(Arrays.copyOf(rtcp, rtcp.length + 14), 0, rtcp.length);
            assertEquals(SrtpErrorStatus.OK, tx.protect(packet));
            assertEquals(SrtpErrorStatus.OK, rx.unprotect(new SrtpPacket(packet.toByteArray())));
            var next = new SrtpPacket(Arrays.copyOf(rtcp, rtcp.length + 14), 0, rtcp.length);
            assertEquals(SrtpErrorStatus.KEY_EXPIRED, tx.protect(next));
            assertEquals(rtcp.length, next.length());
        }
    }

    @Test
    @DisplayName("SRTCP rejects a replayed packet and one older than the window")
    void srtcpReplay() {
        try (var factory = factory()) {
            var tx = factory.newRtcpContext(SSRC);
            var rx = factory.newRtcpContext(SSRC);
            var rtcp = Packets.rtcp(SSRC, Packets.filled(8, 1));
            var packets = new ArrayList<byte[]>();
            for (var i = 0; i < 100; i++) {
                var packet = new SrtpPacket(Arrays.copyOf(rtcp, rtcp.length + 14), 0, rtcp.length);
                assertEquals(SrtpErrorStatus.OK, tx.protect(packet));
                packets.add(packet.toByteArray());
            }
            assertEquals(SrtpErrorStatus.OK, rx.unprotect(new SrtpPacket(packets.get(99).clone())));
            assertEquals(SrtpErrorStatus.REPLAY_FAIL, rx.unprotect(new SrtpPacket(packets.get(99).clone())));
            assertEquals(SrtpErrorStatus.OK, rx.unprotect(new SrtpPacket(packets.get(50).clone())));
            assertEquals(SrtpErrorStatus.REPLAY_OLD, rx.unprotect(new SrtpPacket(packets.get(10).clone())));
        }
    }

    @ParameterizedTest
    @EnumSource(SrtpCryptoSuite.class)
    @DisplayName("never throws on random or truncated input and accepts none of it")
    void fuzz(SrtpCryptoSuite suite) {
        var random = new Random(suite.ordinal());
        try (var factory = new SrtpContextFactory(Packets.filled(suite.masterKeyLength(), 1),
                Packets.filled(suite.masterSaltLength(), 2), suite.policy().withCryptex(
                        suite.policy().encryption() != SrtpPolicy.Encryption.NULL), suite.policy());
             var transformer = new SrtpTransformer(new SrtpContextFactory(Packets.filled(suite.masterKeyLength(), 1),
                     Packets.filled(suite.masterSaltLength(), 2), suite))) {
            var rtp = factory.newRtpContext(SSRC);
            var rtcp = factory.newRtcpContext(SSRC);
            var valid = protect(factory.newRtpContext(SSRC), 9);
            for (var i = 0; i < 20_000; i++) {
                byte[] data;
                if (random.nextBoolean()) {
                    data = new byte[1 + random.nextInt(80)];
                    random.nextBytes(data);
                    data[0] = (byte) (0x80 | (data[0] & 0x3F));
                } else {
                    data = valid.clone();
                    data[random.nextInt(data.length)] ^= (byte) (1 + random.nextInt(255));
                    data = Arrays.copyOf(data, random.nextInt(data.length + 1));
                }
                assertNotEquals(SrtpErrorStatus.OK, rtp.unprotect(new SrtpPacket(data.clone())));
                assertNotEquals(SrtpErrorStatus.OK, rtcp.unprotect(new SrtpPacket(data.clone())));
                assertNotEquals(SrtpErrorStatus.OK, transformer.unprotectRtp(new SrtpPacket(data.clone())));
                assertNotEquals(SrtpErrorStatus.OK, transformer.unprotectRtcp(new SrtpPacket(data.clone())));
            }
            // forged packets with arbitrary sources never create contexts
            assertEquals(0, transformer.sourceCount());
        }
    }

    @Test
    @DisplayName("forgets a source on removeSource and starts it again from a fresh context")
    void removeSource() {
        try (var tx = new SrtpTransformer(KEY, SALT, SUITE); var rx = new SrtpTransformer(KEY, SALT, SUITE)) {
            var packet = Packets.rtp(SSRC, 1, Packets.filled(20, 1));
            var outbound = new SrtpPacket(Arrays.copyOf(packet, packet.length + 10), 0, packet.length);
            assertEquals(SrtpErrorStatus.OK, tx.protectRtp(outbound));
            var wire = outbound.toByteArray();
            assertEquals(SrtpErrorStatus.OK, rx.unprotectRtp(new SrtpPacket(wire.clone())));
            assertEquals(SrtpErrorStatus.REPLAY_FAIL, rx.unprotectRtp(new SrtpPacket(wire.clone())));
            assertEquals(true, rx.removeSource(SSRC));
            assertEquals(false, rx.removeSource(SSRC));
            assertEquals(SrtpErrorStatus.OK, rx.unprotectRtp(new SrtpPacket(wire.clone())));
        }
    }

    @ParameterizedTest
    @EnumSource(SrtpCryptoSuite.class)
    @DisplayName("contexts keep working after the factory that created them is closed and wiped")
    void contextsOutliveFactory(SrtpCryptoSuite suite) {
        var key = Packets.filled(suite.masterKeyLength(), 3);
        var salt = Packets.filled(suite.masterSaltLength(), 4);
        var factory = new SrtpContextFactory(key, salt, suite);
        var tx = factory.newRtpContext(SSRC);
        var before = protect(tx, 1);
        factory.close();
        var after = protect(tx, 2);
        try (var reference = new SrtpContextFactory(key, salt, suite)) {
            var rx = reference.newRtpContext(SSRC);
            assertEquals(SrtpErrorStatus.OK, unprotect(rx, before));
            assertEquals(SrtpErrorStatus.OK, unprotect(rx, after));
        }
    }

    private static SrtpContextFactory factory() {
        return new SrtpContextFactory(KEY, SALT, SUITE);
    }

    private static byte[] protect(SrtpCryptoContext context, int sequence) {
        var plain = Packets.rtp(SSRC, sequence, Packets.filled(24, sequence));
        var packet = new SrtpPacket(Arrays.copyOf(plain, plain.length + context.protectionOverhead()), 0, plain.length);
        assertEquals(SrtpErrorStatus.OK, context.protect(packet));
        return packet.toByteArray();
    }

    private static SrtpErrorStatus status(SrtpCryptoContext context, int sequence) {
        var plain = Packets.rtp(SSRC, sequence, Packets.filled(24, sequence));
        return context.protect(new SrtpPacket(Arrays.copyOf(plain, plain.length + context.protectionOverhead()), 0,
                plain.length));
    }

    private static SrtpErrorStatus unprotect(SrtpCryptoContext context, byte[] srtp) {
        return context.unprotect(new SrtpPacket(srtp.clone()));
    }
}
