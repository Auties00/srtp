package com.github.auties00.srtp.internal;

import java.util.Arrays;

/**
 * The replay state of the sources a transformer evicted, kept for the lifetime of the key: the highest index each
 * source authenticated and the replay window below it, sixteen bytes and a key per source.
 *
 * <p>RFC 3711 section 3.3.2 keeps a receiver's replay list for as long as the key lives. A transformer that drops
 * an idle source's context to bound its memory keeps this much of it, so the source resumes from where it stopped
 * when it sends again, and a packet recorded before the eviction is still refused as a replay.
 *
 * <p>An open-addressing table with linear probing and backward-shift deletion, keyed by the 32-bit source; not
 * thread-safe, the transformer guards it.
 */
public final class RetiredSources {
    private static final int INITIAL_CAPACITY = 16;

    /** The key of an empty slot; no 32-bit source has it. */
    private static final long EMPTY = -1L;

    /** The most sources kept; an insertion beyond it is refused. */
    private final int capacity;

    private long[] keys = newKeys(INITIAL_CAPACITY);
    private long[] indices = new long[INITIAL_CAPACITY];
    private long[] windows = new long[INITIAL_CAPACITY];
    private int size;

    /**
     * Creates an empty table that keeps at most {@code capacity} sources.
     *
     * @param capacity the most sources kept, at least one
     */
    public RetiredSources(int capacity) {
        if (capacity < 1) {
            throw new IllegalArgumentException("capacity must be at least 1: " + capacity);
        }
        this.capacity = capacity;
    }

    /** {@return the number of sources kept} */
    public int size() {
        return size;
    }

    /** {@return how many more sources can be kept} */
    public int remaining() {
        return capacity - size;
    }

    /** {@return the slot of {@code ssrc}, or -1 if it is not kept} */
    public int find(long ssrc) {
        var keys = this.keys;
        var mask = keys.length - 1;
        for (var index = slot(ssrc, mask); ; index = (index + 1) & mask) {
            var key = keys[index];
            if (key == ssrc) {
                return index;
            }
            if (key == EMPTY) {
                return -1;
            }
        }
    }

    /** {@return the highest index of the source at {@code slot}, as returned by {@link #find(long)}} */
    public long index(int slot) {
        return indices[slot];
    }

    /** {@return the replay window of the source at {@code slot}, as returned by {@link #find(long)}} */
    public long window(int slot) {
        return windows[slot];
    }

    /**
     * Keeps the replay state of a source, replacing any it had.
     *
     * @param ssrc   the source, an unsigned 32-bit value
     * @param index  the highest index it authenticated
     * @param window the replay window below that index
     * @return whether the state is kept; {@code false} once the table holds its capacity and not the source
     */
    public boolean put(long ssrc, long index, long window) {
        var existing = find(ssrc);
        if (existing >= 0) {
            indices[existing] = index;
            windows[existing] = window;
            return true;
        }
        if (size >= capacity) {
            return false;
        }
        if ((size + 1) * 2 > keys.length) {
            grow();
        }
        insert(ssrc, index, window);
        size++;
        return true;
    }

    /** Forgets the replay state of a source, if it is kept. */
    public void remove(long ssrc) {
        var hole = find(ssrc);
        if (hole < 0) {
            return;
        }
        var keys = this.keys;
        var mask = keys.length - 1;
        // backward-shift deletion: move each later entry of the run into the hole when its home slot allows it
        for (var next = (hole + 1) & mask; keys[next] != EMPTY; next = (next + 1) & mask) {
            var home = slot(keys[next], mask);
            if (((next - home) & mask) >= ((next - hole) & mask)) {
                keys[hole] = keys[next];
                indices[hole] = indices[next];
                windows[hole] = windows[next];
                hole = next;
            }
        }
        keys[hole] = EMPTY;
        size--;
    }

    private void grow() {
        var oldKeys = keys;
        var oldIndices = indices;
        var oldWindows = windows;
        var length = oldKeys.length * 2;
        keys = newKeys(length);
        indices = new long[length];
        windows = new long[length];
        for (var slot = 0; slot < oldKeys.length; slot++) {
            if (oldKeys[slot] != EMPTY) {
                insert(oldKeys[slot], oldIndices[slot], oldWindows[slot]);
            }
        }
    }

    private void insert(long ssrc, long index, long window) {
        var keys = this.keys;
        var mask = keys.length - 1;
        var slot = slot(ssrc, mask);
        while (keys[slot] != EMPTY) {
            slot = (slot + 1) & mask;
        }
        keys[slot] = ssrc;
        indices[slot] = index;
        windows[slot] = window;
    }

    private static long[] newKeys(int length) {
        var keys = new long[length];
        Arrays.fill(keys, EMPTY);
        return keys;
    }

    private static int slot(long key, int mask) {
        return (int) ((key * 0x9E3779B97F4A7C15L) >>> 40) & mask;
    }
}
