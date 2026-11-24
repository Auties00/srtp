package com.github.auties00.srtp;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Random;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * Covers the configurable replay window: packets resent under their original index far behind the newest one, the
 * window edges, and a randomized comparison of the SRTP and SRTCP windows with a plain set-based model, rollovers and
 * jumps included.
 */
class SrtpReplayWindowTest {
    private static final long SSRC = 0x11223344L;
    private static final SrtpCryptoSuite SUITE = SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80;

    @Test
    @DisplayName("a 1024-packet window accepts a resend 1000 packets behind once, and rejects one 1024 behind")
    void farResendAccepted() {
        try (var sender = factory(64); var receiver = factory(1024)) {
            var tx = sender.newRtpContext(SSRC);
            var rx = receiver.newRtpContext(SSRC);
            var packets = new byte[1100][];
            for (var i = 0; i < packets.length; i++) {
                packets[i] = protectRtp(tx, i);
            }
            for (var i = 0; i < packets.length; i++) {
                if (i != 99 && i != 75 && i != 76) {
                    assertEquals(SrtpErrorStatus.OK, rx.unprotect(new SrtpPacket(packets[i].clone())), "seq " + i);
                }
            }
            // newest is 1099: 99 is 1000 behind, 76 is 1023 behind (the oldest the window holds), 75 is 1024 behind
            assertEquals(SrtpErrorStatus.OK, rx.unprotect(new SrtpPacket(packets[99].clone())));
            assertEquals(SrtpErrorStatus.REPLAY_FAIL, rx.unprotect(new SrtpPacket(packets[99].clone())));
            assertEquals(SrtpErrorStatus.OK, rx.unprotect(new SrtpPacket(packets[76].clone())));
            assertEquals(SrtpErrorStatus.REPLAY_OLD, rx.unprotect(new SrtpPacket(packets[75].clone())));
            assertEquals(SrtpErrorStatus.REPLAY_FAIL, rx.unprotect(new SrtpPacket(packets[500].clone())));
        }
    }

    @Test
    @DisplayName("the default window stays at 64 packets")
    void defaultWindow() {
        assertEquals(SrtpPolicy.MIN_REPLAY_WINDOW_SIZE, SUITE.policy().replayWindowSize());
        try (var sender = factory(64); var receiver = factory(64)) {
            var tx = sender.newRtpContext(SSRC);
            var rx = receiver.newRtpContext(SSRC);
            var packets = new byte[70][];
            for (var i = 0; i < packets.length; i++) {
                packets[i] = protectRtp(tx, i);
            }
            for (var i = 0; i < packets.length; i++) {
                if (i != 5 && i != 6) {
                    assertEquals(SrtpErrorStatus.OK, rx.unprotect(new SrtpPacket(packets[i].clone())));
                }
            }
            // newest is 69: 5 is 64 behind, 6 is 63 behind
            assertEquals(SrtpErrorStatus.REPLAY_OLD, rx.unprotect(new SrtpPacket(packets[5].clone())));
            assertEquals(SrtpErrorStatus.OK, rx.unprotect(new SrtpPacket(packets[6].clone())));
        }
    }

    @Test
    @DisplayName("a policy rejects a window below 64 or above 32768 packets")
    void bounds() {
        var policy = SUITE.policy();
        assertThrows(IllegalArgumentException.class, () -> policy.withReplayWindowSize(63));
        assertThrows(IllegalArgumentException.class, () -> policy.withReplayWindowSize(32769));
        assertEquals(32768, policy.withReplayWindowSize(32768).replayWindowSize());
        assertEquals(1024, policy.withReplayWindowSize(1024).withCryptex(false)
                .withReplayProtection(true, true).replayWindowSize());
    }

    @ParameterizedTest(name = "window {0}")
    @ValueSource(ints = {64, 100, 1000, 1024, 4096})
    @DisplayName("SRTP admits exactly what a set-based model admits, in random order across a rollover")
    void rtpMatchesModel(int window) {
        var random = new Random(window * 31L + 7);
        try (var sender = factory(64); var receiver = factory(window)) {
            var tx = sender.newRtpContext(SSRC);
            var rx = receiver.newRtpContext(SSRC);
            var count = 6000;
            var first = 65536 - 2500;
            var packets = new byte[count][];
            for (var i = 0; i < count; i++) {
                packets[i] = protectRtp(tx, (first + i) & 0xFFFF);
            }
            var order = deliveryOrder(random, count, window);
            var accepted = new HashSet<Integer>();
            var newest = -1;
            for (var i : order) {
                var expected = expected(accepted, newest, i, window);
                var actual = rx.unprotect(new SrtpPacket(packets[i].clone()));
                assertEquals(expected, actual, "packet " + i + " newest " + newest);
                if (actual == SrtpErrorStatus.OK) {
                    accepted.add(i);
                    newest = Math.max(newest, i);
                }
            }
        }
    }

    @ParameterizedTest(name = "window {0}")
    @ValueSource(ints = {64, 333, 1024})
    @DisplayName("SRTCP admits exactly what a set-based model admits, in random order")
    void rtcpMatchesModel(int window) {
        var random = new Random(window * 17L + 3);
        try (var sender = factory(64); var receiver = factory(window)) {
            var tx = sender.newRtcpContext(SSRC);
            var rx = receiver.newRtcpContext(SSRC);
            var count = 3000;
            var packets = new byte[count][];
            for (var i = 0; i < count; i++) {
                var rtcp = Packets.rtcp(SSRC, Packets.filled(24, i));
                var packet = new SrtpPacket(Arrays.copyOf(rtcp, rtcp.length + tx.protectionOverhead()), 0,
                        rtcp.length);
                assertEquals(SrtpErrorStatus.OK, tx.protect(packet));
                packets[i] = packet.toByteArray();
            }
            var accepted = new HashSet<Integer>();
            var newest = -1;
            for (var i : deliveryOrder(random, count, window)) {
                var expected = expected(accepted, newest, i, window);
                var actual = rx.unprotect(new SrtpPacket(packets[i].clone()));
                assertEquals(expected, actual, "packet " + i + " newest " + newest);
                if (actual == SrtpErrorStatus.OK) {
                    accepted.add(i);
                    newest = Math.max(newest, i);
                }
            }
        }
    }

    /** {@return what the model admits: anything newer than the newest, else nothing too old or already accepted} */
    private static SrtpErrorStatus expected(Set<Integer> accepted, int newest, int index, int window) {
        if (index > newest) {
            return SrtpErrorStatus.OK;
        }
        if (newest - index >= window) {
            return SrtpErrorStatus.REPLAY_OLD;
        }
        return accepted.contains(index) ? SrtpErrorStatus.REPLAY_FAIL : SrtpErrorStatus.OK;
    }

    /**
     * {@return a delivery order over `count` packets: mostly in order, with local reordering, jumps ahead, duplicates
     * and late packets around the window edge}
     */
    private static List<Integer> deliveryOrder(Random random, int count, int window) {
        var order = new ArrayList<Integer>();
        var next = 0;
        while (next < count) {
            var step = random.nextInt(100);
            if (step < 70) {
                order.add(next++);
            } else if (step < 80) {
                // a burst delivered in reverse
                var length = Math.min(count - next, 1 + random.nextInt(20));
                for (var i = next + length - 1; i >= next; i--) {
                    order.add(i);
                }
                next += length;
            } else if (step < 85) {
                // a jump ahead, sometimes beyond the window, leaving a gap filled late or never
                next = Math.min(count - 1, next + random.nextInt(window * 2 + 1));
            } else if (next > 0) {
                // a late or repeated packet around the window edge
                var back = 1 + random.nextInt(window + 8);
                order.add(Math.max(0, next - back));
            }
        }
        return order;
    }

    private static SrtpContextFactory factory(int window) {
        var key = Packets.filled(SUITE.masterKeyLength(), 0x2A);
        var salt = Packets.filled(SUITE.masterSaltLength(), 0x3B);
        var policy = SUITE.policy().withReplayWindowSize(window);
        return new SrtpContextFactory(key, salt, policy, policy);
    }

    private static byte[] protectRtp(SrtpCryptoContext context, int sequenceNumber) {
        var rtp = Packets.rtp(SSRC, sequenceNumber, Packets.filled(32, sequenceNumber));
        var packet = new SrtpPacket(Arrays.copyOf(rtp, rtp.length + context.protectionOverhead()), 0, rtp.length);
        assertEquals(SrtpErrorStatus.OK, context.protect(packet));
        return packet.toByteArray();
    }
}
