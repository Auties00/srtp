package com.github.auties00.srtp.internal;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.HashMap;
import java.util.Random;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;

/**
 * Checks the primitive-keyed source table against a {@link HashMap} model under random operations, and its lock-free
 * lookups against concurrent insertions and removals.
 */
class SourceTableTest {
    @Test
    @DisplayName("matches a HashMap model under random inserts, lookups and removals, colliding keys included")
    void model() {
        var random = new Random(7);
        var table = new SourceTable<Long>();
        var model = new HashMap<Long, Long>();
        for (var step = 0; step < 50_000; step++) {
            // a small key space forces collisions, removals of present keys and re-insertions
            var key = random.nextBoolean() ? random.nextInt(64) : (random.nextInt(64) << 20) | 0xFFFF_0000_0000L;
            switch (random.nextInt(4)) {
                case 0 -> {
                    var value = (long) step;
                    var expected = model.putIfAbsent(key, value);
                    assertEquals(expected == null ? value : expected, table.putIfAbsent(key, value));
                }
                case 1 -> {
                    var value = (long) step;
                    var expected = model.computeIfAbsent(key, _ -> value);
                    assertEquals(expected, table.computeIfAbsent(key, _ -> value));
                }
                case 2 -> assertEquals(model.remove(key), table.remove(key));
                default -> assertEquals(model.get(key), table.get(key));
            }
            assertEquals(model.size(), table.size());
        }
        var sum = new long[1];
        table.forEach(value -> sum[0] += value);
        assertEquals(model.values().stream().mapToLong(Long::longValue).sum(), sum[0]);
    }

    @Test
    @DisplayName("never loses a key that is not being removed while other keys are inserted and removed concurrently")
    void concurrentReaders() throws Exception {
        var table = new SourceTable<String>();
        for (var key = 0; key < 32; key++) {
            table.putIfAbsent(key, "stable-" + key);
        }
        var failure = new AtomicReference<Throwable>();
        var done = new CountDownLatch(4);
        var stop = System.nanoTime() + 1_000_000_000L;
        for (var thread = 0; thread < 2; thread++) {
            Thread.ofPlatform().start(() -> {
                try {
                    var random = new Random();
                    while (System.nanoTime() < stop) {
                        var key = random.nextInt(32);
                        assertEquals("stable-" + key, table.get(key));
                        assertNull(table.get(1_000_000 + random.nextInt(1000)));
                    }
                } catch (Throwable throwable) {
                    failure.compareAndSet(null, throwable);
                } finally {
                    done.countDown();
                }
            });
        }
        for (var thread = 0; thread < 2; thread++) {
            var base = 2_000_000L * (thread + 1);
            Thread.ofPlatform().start(() -> {
                try {
                    var random = new Random();
                    while (System.nanoTime() < stop) {
                        var key = base + random.nextInt(500);
                        var value = "churn-" + key;
                        assertSame(table.computeIfAbsent(key, _ -> value), table.get(key));
                        table.remove(key);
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
        assertEquals(32, table.size());
    }
}
