package com.github.auties00.srtp;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.util.Arrays;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * Drives one pair of transformers from several threads at once, one source per thread, so that context creation,
 * lookups and transforms of different sources interleave; every packet must still round-trip.
 */
class SrtpTransformerConcurrencyTest {
    private static final int THREADS = 8;
    private static final int PACKETS = 3_000;

    @ParameterizedTest
    @EnumSource(value = SrtpCryptoSuite.class, names = {"AES_CM_128_HMAC_SHA1_80", "AEAD_AES_128_GCM"})
    @DisplayName("protects and unprotects many sources concurrently through shared transformers")
    void concurrentSources(SrtpCryptoSuite suite) throws Exception {
        var key = Packets.filled(suite.masterKeyLength(), 1);
        var salt = Packets.filled(suite.masterSaltLength(), 2);
        try (var tx = new SrtpTransformer(key, salt, suite); var rx = new SrtpTransformer(key, salt, suite)) {
            var failure = new AtomicReference<Throwable>();
            var done = new CountDownLatch(THREADS);
            for (var thread = 0; thread < THREADS; thread++) {
                var ssrc = 0x1000L + thread;
                Thread.ofPlatform().start(() -> {
                    try {
                        for (var sequence = 0; sequence < PACKETS; sequence++) {
                            var plain = Packets.rtp(ssrc, sequence & 0xFFFF, Packets.filled(40, sequence));
                            var packet = new SrtpPacket(Arrays.copyOf(plain, plain.length + 16), 0, plain.length);
                            assertEquals(SrtpErrorStatus.OK, tx.protectRtp(packet));
                            var inbound = new SrtpPacket(packet.toByteArray());
                            assertEquals(SrtpErrorStatus.OK, rx.unprotectRtp(inbound));
                            assertArrayEquals(plain, inbound.toByteArray());
                            var rtcp = Packets.rtcp(ssrc, Packets.filled(8, sequence));
                            var report = new SrtpPacket(Arrays.copyOf(rtcp, rtcp.length + 20), 0, rtcp.length);
                            assertEquals(SrtpErrorStatus.OK, tx.protectRtcp(report));
                            assertEquals(SrtpErrorStatus.OK, rx.unprotectRtcp(new SrtpPacket(report.toByteArray())));
                        }
                    } catch (Throwable throwable) {
                        failure.compareAndSet(null, throwable);
                    } finally {
                        done.countDown();
                    }
                });
            }
            done.await();
            if (failure.get() != null) {
                throw new AssertionError(failure.get());
            }
            assertEquals(THREADS, rx.sourceCount());
        }
    }
}
