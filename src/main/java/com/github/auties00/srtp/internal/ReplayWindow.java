package com.github.auties00.srtp.internal;

import java.util.Arrays;

/**
 * The record of which recent packet indices a receiver has accepted, the sliding window of RFC 3711 section 3.3.2.
 *
 * <p>The window holds one bit per index in a ring of {@code long} words whose capacity is the smallest power of two,
 * at least 64, that covers the window size: the bit of an index sits at the index modulo the capacity, so moving the
 * highest index forward clears only the bits of the indices it skips, and accepting a late packet sets a single bit.
 * Neither allocates. The owner keeps the highest index itself and only asks about indices less than {@link #size()}
 * below it, which the ring always describes exactly.
 *
 * <p>A window is not thread-safe; it belongs to one crypto context.
 */
public final class ReplayWindow {
    private final int size;
    private final long[] words;
    private final long mask;

    /**
     * Creates an empty window.
     *
     * @param size the number of indices, the highest included, that the window tracks; at least 1
     */
    public ReplayWindow(int size) {
        if (size < 1) {
            throw new IllegalArgumentException("replay window size must be positive: " + size);
        }
        var capacity = Math.max(Long.SIZE, Integer.highestOneBit(size - 1) << 1);
        this.size = size;
        this.words = new long[capacity / Long.SIZE];
        this.mask = capacity - 1;
    }

    /** {@return the number of indices, the highest included, that the window tracks} */
    public int size() {
        return size;
    }

    /** Forgets every index. */
    public void clear() {
        Arrays.fill(words, 0L);
    }

    /**
     * {@return whether the index was accepted}
     *
     * @param index an index less than {@link #size()} below the highest accepted one
     */
    public boolean contains(long index) {
        var position = index & mask;
        return (words[(int) (position >>> 6)] & (1L << position)) != 0;
    }

    /**
     * Records an accepted index.
     *
     * @param index an index less than {@link #size()} below the highest accepted one, or the highest itself
     */
    public void mark(long index) {
        var position = index & mask;
        words[(int) (position >>> 6)] |= 1L << position;
    }

    /**
     * Moves the highest accepted index forward and records the new one; the indices skipped over are recorded as
     * not received.
     *
     * @param highest the highest index accepted so far
     * @param index   the new highest index, above {@code highest}
     */
    public void advance(long highest, long index) {
        var skipped = index - highest;
        if (skipped > mask) {
            clear();
        } else {
            var next = highest + 1;
            while (skipped > 0) {
                var position = (int) (next & mask);
                var bit = position & 63;
                var run = (int) Math.min(skipped, Long.SIZE - bit);
                var bits = run == Long.SIZE ? -1L : ((1L << run) - 1) << bit;
                words[position >>> 6] &= ~bits;
                next += run;
                skipped -= run;
            }
        }
        mark(index);
    }

    /**
     * {@return the record of the 64 indices up to and including {@code highest}, bit {@code k} set when the index
     * {@code highest - k} was accepted}
     *
     * @param highest the highest index accepted so far
     */
    public long recent(long highest) {
        var bits = 0L;
        var tracked = Math.min(Long.SIZE, size);
        for (var k = 0; k < tracked; k++) {
            if (contains(highest - k)) {
                bits |= 1L << k;
            }
        }
        return bits;
    }

    /**
     * Restores a window from what {@link #recent(long)} returned for the same highest index. The indices more than
     * 64 below {@code highest} are no longer known, so they are recorded as accepted: a packet that old is refused as
     * a replay rather than risk accepting one twice.
     *
     * @param highest the highest index accepted
     * @param recent  the record of the 64 indices up to and including {@code highest}
     */
    public void resume(long highest, long recent) {
        Arrays.fill(words, -1L);
        var tracked = Math.min(Long.SIZE, size);
        for (var k = 0; k < tracked; k++) {
            if ((recent & (1L << k)) == 0) {
                var position = (highest - k) & mask;
                words[(int) (position >>> 6)] &= ~(1L << position);
            }
        }
    }
}
