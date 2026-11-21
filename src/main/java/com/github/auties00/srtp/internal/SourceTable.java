package com.github.auties00.srtp.internal;

import java.util.function.LongFunction;

/**
 * A concurrent map from a 32-bit synchronization source to a value, keyed by a primitive {@code long}.
 *
 * <p>Lookups are lock-free and allocation-free: they read one immutable open-addressing snapshot through a
 * volatile field. Insertions and removals are rare (a session adds a source when it first sees it), so they copy
 * the snapshot under a lock and publish the copy. A {@link java.util.concurrent.ConcurrentHashMap} with boxed
 * {@link Long} keys would allocate a key on every packet instead.
 *
 * @param <V> the value type
 */
public final class SourceTable<V> {
    private static final int INITIAL_CAPACITY = 8;

    private final Object lock = new Object();
    private volatile Snapshot snapshot = new Snapshot(new long[INITIAL_CAPACITY], new Object[INITIAL_CAPACITY], 0);

    /**
     * An immutable table: {@code values[i] == null} marks an empty slot, probing is linear, the capacity is a power
     * of two and at least twice the size.
     */
    private record Snapshot(long[] keys, Object[] values, int size) {
    }

    /** {@return the value of {@code key}, or {@code null} if there is none} */
    @SuppressWarnings("unchecked")
    public V get(long key) {
        var current = snapshot;
        var keys = current.keys;
        var values = current.values;
        var mask = keys.length - 1;
        for (var index = slot(key, mask); ; index = (index + 1) & mask) {
            var value = values[index];
            if (value == null) {
                return null;
            }
            if (keys[index] == key) {
                return (V) value;
            }
        }
    }

    /**
     * {@return the value of {@code key}, creating and inserting it with {@code factory} if there is none}
     *
     * <p>The factory runs under the table's lock, at most once per absent key.
     */
    public V computeIfAbsent(long key, LongFunction<? extends V> factory) {
        var value = get(key);
        if (value != null) {
            return value;
        }
        synchronized (lock) {
            value = get(key);
            if (value != null) {
                return value;
            }
            var created = factory.apply(key);
            insertLocked(key, created);
            return created;
        }
    }

    /** {@return the value already mapped to {@code key}, or {@code value} after inserting it} */
    public V putIfAbsent(long key, V value) {
        synchronized (lock) {
            var existing = get(key);
            if (existing != null) {
                return existing;
            }
            insertLocked(key, value);
            return value;
        }
    }

    /** {@return the value that was mapped to {@code key}, now removed, or {@code null} if there was none} */
    public V remove(long key) {
        synchronized (lock) {
            var removed = get(key);
            if (removed == null) {
                return null;
            }
            var current = snapshot;
            var keys = new long[current.keys.length];
            var values = new Object[current.values.length];
            var mask = keys.length - 1;
            for (var index = 0; index < current.values.length; index++) {
                var value = current.values[index];
                if (value != null && current.keys[index] != key) {
                    place(keys, values, mask, current.keys[index], value);
                }
            }
            snapshot = new Snapshot(keys, values, current.size - 1);
            return removed;
        }
    }

    /** {@return the number of mapped sources} */
    public int size() {
        return snapshot.size;
    }

    /** Calls {@code action} on every value. */
    @SuppressWarnings("unchecked")
    public void forEach(java.util.function.Consumer<? super V> action) {
        for (var value : snapshot.values) {
            if (value != null) {
                action.accept((V) value);
            }
        }
    }

    private void insertLocked(long key, V value) {
        var current = snapshot;
        var capacity = current.keys.length;
        if ((current.size + 1) * 2 > capacity) {
            capacity *= 2;
        }
        var keys = new long[capacity];
        var values = new Object[capacity];
        var mask = capacity - 1;
        for (var index = 0; index < current.values.length; index++) {
            var existing = current.values[index];
            if (existing != null) {
                place(keys, values, mask, current.keys[index], existing);
            }
        }
        place(keys, values, mask, key, value);
        snapshot = new Snapshot(keys, values, current.size + 1);
    }

    private static void place(long[] keys, Object[] values, int mask, long key, Object value) {
        var index = slot(key, mask);
        while (values[index] != null) {
            index = (index + 1) & mask;
        }
        keys[index] = key;
        values[index] = value;
    }

    private static int slot(long key, int mask) {
        // Fibonacci hashing spreads sequential and random SSRCs alike over the table
        return (int) ((key * 0x9E3779B97F4A7C15L) >>> 40) & mask;
    }
}
