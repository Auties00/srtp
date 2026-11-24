package com.github.auties00.srtp;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.lang.management.ManagementFactory;
import java.util.Arrays;
import java.util.Random;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * Checks how a transformer admits sources it has not seen: forged packets with fresh sources are authenticated by a
 * spare context instead of a new one each, a bounded transformer evicts idle sources once full, and a rebound spare
 * starts every source with fresh replay state.
 */
class SrtpTransformerAdmissionTest {
    private static final SrtpCryptoSuite SUITE = SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80;

    private static SrtpTransformer transformer(SrtpCryptoSuite suite, int maxSources) {
        var key = Packets.filled(suite.masterKeyLength(), 1);
        var salt = Packets.filled(suite.masterSaltLength(), 2);
        return new SrtpTransformer(new SrtpContextFactory(key, salt, suite), maxSources);
    }

    private static byte[] protect(SrtpTransformer sender, long ssrc, int sequence, SrtpCryptoSuite suite) {
        var plain = Packets.rtp(ssrc, sequence, Packets.filled(40, sequence));
        var packet = new SrtpPacket(Arrays.copyOf(plain, plain.length + 16), 0, plain.length);
        assertEquals(SrtpErrorStatus.OK, sender.protectRtp(packet));
        return packet.toByteArray();
    }

    @ParameterizedTest
    @EnumSource(value = SrtpCryptoSuite.class, names = {"AES_CM_128_HMAC_SHA1_80", "AEAD_AES_128_GCM"})
    @DisplayName("forged packets with fresh sources allocate no context each, so they cost as little as on a known source")
    void forgedFreshSources(SrtpCryptoSuite suite) {
        var bean = ManagementFactory.getThreadMXBean();
        assumeTrue(bean instanceof com.sun.management.ThreadMXBean sun && sun.isThreadAllocatedMemorySupported());
        var allocation = (com.sun.management.ThreadMXBean) bean;
        allocation.setThreadAllocatedMemoryEnabled(true);
        var key = Packets.filled(suite.masterKeyLength(), 1);
        var salt = Packets.filled(suite.masterSaltLength(), 2);
        try (var receiver = new SrtpTransformer(key, salt, suite); var sender = new SrtpTransformer(key, salt, suite)) {
            // one authenticated packet makes 0x1234 a known source
            var plain = Packets.rtp(0x1234, 1, new byte[40]);
            var first = new SrtpPacket(Arrays.copyOf(plain, plain.length + 16), 0, plain.length);
            assertEquals(SrtpErrorStatus.OK, sender.protectRtp(first));
            assertEquals(SrtpErrorStatus.OK, receiver.unprotectRtp(new SrtpPacket(first.toByteArray())));
            var known = forgedCost(allocation, receiver, false);
            var fresh = forgedCost(allocation, receiver, true);
            System.out.println(suite + " forged packet: " + known + " B on a known source, " + fresh + " B on fresh ones");
            // building a context allocates its ciphers, digests and buffers, several kilobytes
            assertTrue(fresh < known + 600, fresh + " bytes per forged fresh-source packet against " + known);
            assertEquals(1, receiver.sourceCount());
        }
    }

    private static long forgedCost(com.sun.management.ThreadMXBean allocation, SrtpTransformer receiver, boolean fresh) {
        var random = new Random(3);
        var forged = Packets.rtp(0x1234, 2, new byte[40]);
        var bytes = Arrays.copyOf(forged, forged.length + 16);
        var rounds = 20_000;
        long before = 0;
        for (var round = 0; round < 3 * rounds; round++) {
            if (round == 2 * rounds) {
                before = allocation.getCurrentThreadAllocatedBytes();
            }
            if (fresh) {
                var ssrc = random.nextInt();
                bytes[8] = (byte) (ssrc >>> 24);
                bytes[9] = (byte) (ssrc >>> 16);
                bytes[10] = (byte) (ssrc >>> 8);
                bytes[11] = (byte) ssrc;
            }
            var status = receiver.unprotectRtp(new SrtpPacket(bytes, 0, bytes.length));
            assertTrue(status == SrtpErrorStatus.AUTH_FAIL || status == SrtpErrorStatus.INVALID_PACKET, status::toString);
        }
        return (allocation.getCurrentThreadAllocatedBytes() - before) / rounds;
    }

    @Test
    @DisplayName("a spare rebound after a forged packet gives the next source fresh replay state and the right keystream")
    void reboundSpare() {
        try (var sender = transformer(SUITE, Integer.MAX_VALUE); var receiver = transformer(SUITE, Integer.MAX_VALUE)) {
            var first = protect(sender, 0x1111, 100, SUITE);
            var tampered = first.clone();
            tampered[tampered.length - 1] ^= 1;
            assertEquals(SrtpErrorStatus.AUTH_FAIL, receiver.unprotectRtp(new SrtpPacket(tampered)));
            var copy = first.clone();
            var packet = new SrtpPacket(copy);
            assertEquals(SrtpErrorStatus.OK, receiver.unprotectRtp(packet));
            assertArrayEquals(Packets.rtp(0x1111, 100, Packets.filled(40, 100)), packet.toByteArray());
            assertEquals(SrtpErrorStatus.REPLAY_FAIL, receiver.unprotectRtp(new SrtpPacket(first.clone())));
            var other = protect(sender, 0x2222, 7, SUITE);
            var decoded = new SrtpPacket(other.clone());
            assertEquals(SrtpErrorStatus.OK, receiver.unprotectRtp(decoded));
            assertArrayEquals(Packets.rtp(0x2222, 7, Packets.filled(40, 7)), decoded.toByteArray());
            assertEquals(SrtpErrorStatus.OK, receiver.unprotectRtp(new SrtpPacket(protect(sender, 0x1111, 101, SUITE))));
            assertEquals(2, receiver.sourceCount());
        }
    }

    @Test
    @DisplayName("a bounded transformer keeps at most its bound of sources while a peer churns them, keeps the active ones, and refuses new ones once it can keep no more replay state")
    void boundedChurn() {
        var bound = 64;
        try (var sender = transformer(SUITE, Integer.MAX_VALUE); var receiver = transformer(SUITE, bound)) {
            var active = 0xA0A0L;
            var activeSequence = 0;
            var admitted = 0;
            for (var ssrc = 1L; ssrc <= 20_000; ssrc++) {
                var status = receiver.unprotectRtp(new SrtpPacket(protect(sender, ssrc, 1, SUITE)));
                // once it keeps the replay state of as many evicted sources as it can, new sources are refused
                if (admitted < bound * (SrtpTransformer.RETIRED_PER_SOURCE + 1) - 1) {
                    assertEquals(SrtpErrorStatus.OK, status);
                    admitted++;
                } else {
                    assertEquals(SrtpErrorStatus.KEY_EXPIRED, status);
                }
                if (ssrc % 4 == 0) {
                    assertEquals(SrtpErrorStatus.OK,
                            receiver.unprotectRtp(new SrtpPacket(protect(sender, active, ++activeSequence, SUITE))));
                }
                assertTrue(receiver.sourceCount() <= bound, () -> receiver.sourceCount() + " sources");
            }
            // the active source was never evicted, so a replay of its last packet is still refused
            var last = protect(sender, active, ++activeSequence, SUITE);
            assertEquals(SrtpErrorStatus.OK, receiver.unprotectRtp(new SrtpPacket(last.clone())));
            assertEquals(SrtpErrorStatus.REPLAY_FAIL, receiver.unprotectRtp(new SrtpPacket(last.clone())));
        }
    }

    @Test
    @DisplayName("contexts created to protect are never evicted")
    void protectingNeverEvicted() {
        var gcm = SrtpCryptoSuite.AEAD_AES_128_GCM;
        try (var both = transformer(gcm, 4); var peer = transformer(gcm, Integer.MAX_VALUE)) {
            var plain = Packets.rtp(0x7777, 1, Packets.filled(40, 1));
            assertEquals(SrtpErrorStatus.OK, both.protectRtp(new SrtpPacket(Arrays.copyOf(plain, plain.length + 16), 0, plain.length)));
            for (var ssrc = 1L; ssrc <= 100; ssrc++) {
                assertEquals(SrtpErrorStatus.OK, both.unprotectRtp(new SrtpPacket(protect(peer, ssrc, 1, gcm))));
            }
            // a fresh context for 0x7777 would start at index 1 again and reuse keystream; the kept one refuses it
            var again = Packets.rtp(0x7777, 1, Packets.filled(40, 1));
            assertEquals(SrtpErrorStatus.REPLAY_FAIL,
                    both.protectRtp(new SrtpPacket(Arrays.copyOf(again, again.length + 16), 0, again.length)));
        }
    }

    @Test
    @DisplayName("refuses a bound below one")
    void invalidBound() {
        var key = Packets.filled(SUITE.masterKeyLength(), 1);
        var salt = Packets.filled(SUITE.masterSaltLength(), 2);
        assertThrows(IllegalArgumentException.class, () -> new SrtpTransformer(new SrtpContextFactory(key, salt, SUITE), 0));
    }

    private static void assertArrayEquals(byte[] expected, byte[] actual) {
        org.junit.jupiter.api.Assertions.assertArrayEquals(expected, actual);
    }
}
