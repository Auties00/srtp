package com.github.auties00.srtp;

import java.lang.foreign.MemorySegment;
import java.util.Arrays;
import java.util.Objects;

/**
 * A mutable view over a packet held in a byte array.
 *
 * <p>SRTP is transformed in place: encryption and decryption never copy the payload, and the only length
 * change is the authentication tag that protection appends and unprotection removes. A {@code SrtpPacket}
 * therefore wraps a backing array together with the {@code offset} and {@code length} of the live region,
 * and the transforms mutate that region directly.
 *
 * <p>Protection grows the packet by a fixed, precomputable amount (the authentication tag, plus the index
 * word for SRTCP), given by {@code protectionOverhead()} on the context or
 * {@link SrtpContextFactory#rtpProtectionOverhead()} and {@link SrtpContextFactory#rtcpProtectionOverhead()}.
 * The backing array must have room for it, so size it as {@code packetLength + overhead} when you allocate.
 * The transform then runs entirely in place: no allocation, no copy, and the backing array is never replaced,
 * so {@link #buffer()} stays valid across calls. Handing protection a buffer without that headroom is a
 * programming error and raises an {@link IllegalArgumentException} rather than silently reallocating.
 *
 * <p>A {@code SrtpPacket} is not thread-safe. Like the crypto contexts that consume it, a single instance is
 * meant to be driven by one thread at a time.
 */
public final class SrtpPacket {
    private final byte[] buffer;
    private final int offset;
    private int length;

    /**
     * Wraps the whole of the given array.
     *
     * @param buffer the backing array
     */
    public SrtpPacket(byte[] buffer) {
        this(buffer, 0, buffer.length);
    }

    /**
     * Wraps a region of the given array.
     *
     * @param buffer the backing array
     * @param offset the index of the first live byte
     * @param length the number of live bytes
     */
    public SrtpPacket(byte[] buffer, int offset, int length) {
        Objects.requireNonNull(buffer, "buffer");
        Objects.checkFromIndexSize(offset, length, buffer.length);
        this.buffer = buffer;
        this.offset = offset;
        this.length = length;
    }

    /** {@return the backing array; a transform mutates it in place and never replaces it} */
    public byte[] buffer() {
        return buffer;
    }

    /** {@return the index of the first live byte within {@link #buffer()}} */
    public int offset() {
        return offset;
    }

    /** {@return the number of live bytes} */
    public int length() {
        return length;
    }

    /** {@return a fresh array holding a copy of the live region} */
    public byte[] toByteArray() {
        return Arrays.copyOfRange(buffer, offset, offset + length);
    }

    /**
     * {@return a read-only {@link MemorySegment} view of the live region}
     *
     * <p>The segment shares the backing array, so it is a view rather than a copy: it reflects any later
     * transform of this packet, and being read-only it cannot mutate the packet through it. Pass
     * {@code segment.asByteBuffer()} to a {@link java.nio.channels.DatagramChannel} to write it out without
     * copying, or {@code segment.toArray(java.lang.foreign.ValueLayout.JAVA_BYTE)} for an independent array.
     */
    public MemorySegment toMemorySegment() {
        return MemorySegment.ofArray(buffer).asSlice(offset, length).asReadOnly();
    }

    @Override
    public String toString() {
        return "SrtpPacket[offset=" + offset + ", length=" + length + ", capacity=" + buffer.length + ']';
    }

    /**
     * Verifies the backing array can hold {@code extra} more bytes after the live region.
     *
     * @throws IllegalArgumentException if there is not enough room; reserve the context's protection overhead
     *                                  as spare bytes when allocating the buffer to avoid this
     */
    void requireTailroom(int extra) {
        var available = buffer.length - (offset + length);
        if (available < extra) {
            throw new IllegalArgumentException(
                    "SrtpPacket backing array is too small: protection needs " + extra
                            + " spare byte(s) after the packet but only " + available + " are available");
        }
    }

    /** Grows the live region by {@code delta} bytes; the caller must have reserved tailroom first. */
    void growLength(int delta) {
        length += delta;
    }

    /** Shrinks the live region by {@code delta} bytes. */
    void shrinkLength(int delta) {
        length -= delta;
    }
}
