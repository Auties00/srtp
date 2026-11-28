package com.github.auties00.srtp;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * Unprotects a burst of one source on one thread while another thread admits enough new sources into a full bounded
 * transformer to evict it, then replays every packet the burst accepted: an eviction that snapshots the replay state
 * of a source while one of its packets is still being authenticated would let that packet be accepted again after the
 * source resumes. The race is timing-dependent, so the suite runs many trials; before the fix it accepted a few
 * replays every few hundred trials.
 */
class SrtpTransformerEvictionRaceTest {
    private static final SrtpCryptoSuite SUITE = SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80;
    private static final int BOUND = 8;
    private static final int TRIALS = 3_000;
    private static final int BURST = 64;
    private static final int ADMISSIONS = 24;
    private static final long RACED = 1;

    private static SrtpTransformer transformer(int maxSources) {
        var key = Packets.filled(SUITE.masterKeyLength(), 1);
        var salt = Packets.filled(SUITE.masterSaltLength(), 2);
        return new SrtpTransformer(new SrtpContextFactory(key, salt, SUITE), maxSources);
    }

    private static byte[] protect(SrtpTransformer sender, boolean rtcp, long ssrc, int sequence) {
        if (rtcp) {
            var plain = Packets.rtcp(ssrc, Packets.filled(20, sequence));
            var packet = new SrtpPacket(Arrays.copyOf(plain, plain.length + 24), 0, plain.length);
            assertEquals(SrtpErrorStatus.OK, sender.protectRtcp(packet));
            return packet.toByteArray();
        }
        var plain = Packets.rtp(ssrc, sequence & 0xFFFF, Packets.filled(20, sequence));
        var packet = new SrtpPacket(Arrays.copyOf(plain, plain.length + 16), 0, plain.length);
        assertEquals(SrtpErrorStatus.OK, sender.protectRtp(packet));
        return packet.toByteArray();
    }

    private static SrtpErrorStatus unprotect(SrtpTransformer receiver, boolean rtcp, byte[] packet) {
        var inbound = new SrtpPacket(packet.clone());
        return rtcp ? receiver.unprotectRtcp(inbound) : receiver.unprotectRtp(inbound);
    }

    @ParameterizedTest(name = "rtcp = {0}")
    @ValueSource(booleans = {false, true})
    @DisplayName("a packet accepted while its source was being evicted is refused as a replay after the source resumes")
    void noReplayAcrossConcurrentEviction(boolean rtcp) throws Exception {
        ExecutorService pool = Executors.newFixedThreadPool(2);
        try (var sender = transformer(Integer.MAX_VALUE)) {
            // every trial has a receiver of its own, so the same packets serve them all
            var raced = new ArrayList<byte[]>(BURST + 1);
            for (var sequence = 0; sequence <= BURST; sequence++) {
                raced.add(protect(sender, rtcp, RACED, sequence));
            }
            var fresh = new ArrayList<byte[]>(BOUND - 1 + ADMISSIONS);
            for (var index = 0; index < BOUND - 1 + ADMISSIONS; index++) {
                fresh.add(protect(sender, rtcp, 0x10000L + index, 0));
            }
            var base = 0;
            var replays = 0;
            for (var trial = 0; trial < TRIALS; trial++) {
                try (var receiver = transformer(BOUND)) {
                    assertEquals(SrtpErrorStatus.OK, unprotect(receiver, rtcp, raced.get(base)));
                    for (var index = 0; index < BOUND - 1; index++) {
                        assertEquals(SrtpErrorStatus.OK, unprotect(receiver, rtcp, fresh.get(index)));
                    }
                    var accepted = new boolean[BURST + 1];
                    var start = new CyclicBarrier(2);
                    Future<?> burst = pool.submit(() -> {
                        start.await();
                        for (var offset = 1; offset <= BURST; offset++) {
                            accepted[offset] = unprotect(receiver, rtcp, raced.get(base + offset)) == SrtpErrorStatus.OK;
                        }
                        return null;
                    });
                    Future<?> admissions = pool.submit(() -> {
                        start.await();
                        for (var index = BOUND - 1; index < fresh.size(); index++) {
                            unprotect(receiver, rtcp, fresh.get(index));
                        }
                        return null;
                    });
                    burst.get();
                    admissions.get();
                    for (var offset = 1; offset <= BURST; offset++) {
                        if (accepted[offset] && unprotect(receiver, rtcp, raced.get(base + offset)) == SrtpErrorStatus.OK) {
                            replays++;
                        }
                    }
                }
            }
            assertEquals(0, replays, "replays accepted across " + TRIALS + " trials");
        } finally {
            pool.shutdownNow();
        }
    }
}
