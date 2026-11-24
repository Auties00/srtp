package com.github.auties00.srtp.internal;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Checks the record a window keeps of an evicted source: the 64 most recent indices survive exactly, and every older
 * index of a wider window is refused afterwards.
 */
class ReplayWindowTest {
    @ParameterizedTest
    @ValueSource(ints = {64, 100, 1024, 32768})
    @DisplayName("recent and resume keep the 64 newest indices and refuse every older one")
    void recentAndResume(int size) {
        var window = new ReplayWindow(size);
        var highest = 100_000L;
        for (var index = highest - size + 1; index <= highest; index++) {
            if (index % 3 != 0) {
                window.mark(index);
            }
        }
        var recent = window.recent(highest);
        var resumed = new ReplayWindow(size);
        resumed.resume(highest, recent);
        for (var k = 0; k < size; k++) {
            var index = highest - k;
            if (k < Long.SIZE) {
                assertEquals(window.contains(index), resumed.contains(index), "index " + k + " below the highest");
            } else {
                assertTrue(resumed.contains(index), "index " + k + " below the highest is refused");
            }
        }
        resumed.advance(highest, highest + 5);
        for (var index = highest + 1; index < highest + 5; index++) {
            assertFalse(resumed.contains(index));
        }
        assertTrue(resumed.contains(highest + 5));
    }
}
