package com.github.auties00.srtp.internal;

import java.lang.invoke.MethodHandles;
import java.lang.invoke.VarHandle;
import java.util.function.LongFunction;

/**
 * A concurrent map from a 32-bit synchronization source to a value, keyed by a primitive {@code long}.
 *
 * <p>Lookups are lock-free and allocation-free: they read an open-addressing table through a volatile field and
 * each slot's value with acquire semantics. A {@link java.util.concurrent.ConcurrentHashMap} with boxed
 * {@link Long} keys would allocate a key on every packet instead.
 *
 * <p>Insertions and removals take a lock and change the table in place, so each costs constant time on average
 * however many sources the table holds: an insertion writes a key into an empty slot and then publishes its value,
 * and a removal replaces the value with a marker that lookups probe past. A slot that once held a key keeps that key
 * until the table is rebuilt, so a lookup that reads a published value always reads the key it was stored under.
 * The table is rebuilt, without the markers, into a new array once live entries and markers fill half of it.
 *
 * @param <V> the value type
 */
public final class SourceTable<V> {
    private static final int INITIAL_CAPACITY = 8;

    /** The value of a slot whose entry was removed; lookups probe past it, insertions never reuse it. */
    private static final Object REMOVED = new Object();

    private static final VarHandle SLOTS = MethodHandles.arrayElementVarHandle(Object[].class);

    private final Object lock = new Object();

    /** The current table; replaced, under {@link #lock}, only by a rebuild. */
    private volatile Table table = new Table(new long[INITIAL_CAPACITY], new Object[INITIAL_CAPACITY]);

    /** The live entries; written under {@link #lock}. */
    private volatile int size;

    /** The removal markers in the current table; guarded by {@link #lock}. */
    private int removed;

    /**
     * An open-addressing table: a {@code null} value marks a slot never used, {@link #REMOVED} a removed entry;
     * probing is linear and the capacity is a power of two.
     */
    private record Table(long[] keys, Object[] values) {
    }

    /** {@return the value of {@code key}, or {@code null} if there is none} */
    @SuppressWarnings("unchecked")
    public V get(long key) {
        var current = table;
        var keys = current.keys;
        var values = current.values;
        var mask = keys.length - 1;
        for (var index = slot(key, mask); ; index = (index + 1) & mask) {
            var value = SLOTS.getAcquire(values, index);
            if (value == null) {
                return null;
            }
            if (value != REMOVED && keys[index] == key) {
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
    @SuppressWarnings("unchecked")
    public V remove(long key) {
        synchronized (lock) {
            var current = table;
            var keys = current.keys;
            var values = current.values;
            var mask = keys.length - 1;
            for (var index = slot(key, mask); ; index = (index + 1) & mask) {
                var value = values[index];
                if (value == null) {
                    return null;
                }
                if (value != REMOVED && keys[index] == key) {
                    SLOTS.setRelease(values, index, REMOVED);
                    removed++;
                    size = size - 1;
                    return (V) value;
                }
            }
        }
    }

    /** {@return the number of mapped sources} */
    public int size() {
        return size;
    }

    /** Calls {@code action} on every value. */
    @SuppressWarnings("unchecked")
    public void forEach(java.util.function.Consumer<? super V> action) {
        var values = table.values;
        for (var index = 0; index < values.length; index++) {
            var value = SLOTS.getAcquire(values, index);
            if (value != null && value != REMOVED) {
                action.accept((V) value);
            }
        }
    }

    private void insertLocked(long key, V value) {
        var current = table;
        if ((size + removed + 1) * 2 > current.keys.length) {
            current = rebuildLocked(size + 1);
        }
        var keys = current.keys;
        var values = current.values;
        var mask = keys.length - 1;
        var index = slot(key, mask);
        while (values[index] != null) {
            index = (index + 1) & mask;
        }
        // the key first: a lookup that acquires the value then reads the key it was stored under
        keys[index] = key;
        SLOTS.setRelease(values, index, value);
        size = size + 1;
    }

    /** Copies the live entries into a new table with room for {@code entries} at half occupancy and publishes it. */
    private Table rebuildLocked(int entries) {
        var capacity = INITIAL_CAPACITY;
        while (entries * 2 > capacity) {
            capacity *= 2;
        }
        var current = table;
        var keys = new long[capacity];
        var values = new Object[capacity];
        var mask = capacity - 1;
        for (var index = 0; index < current.values.length; index++) {
            var existing = current.values[index];
            if (existing != null && existing != REMOVED) {
                var target = slot(current.keys[index], mask);
                while (values[target] != null) {
                    target = (target + 1) & mask;
                }
                keys[target] = current.keys[index];
                values[target] = existing;
            }
        }
        var rebuilt = new Table(keys, values);
        table = rebuilt;
        removed = 0;
        return rebuilt;
    }

    private static int slot(long key, int mask) {
        // Fibonacci hashing spreads sequential and random SSRCs alike over the table
        return (int) ((key * 0x9E3779B97F4A7C15L) >>> 40) & mask;
    }
}
