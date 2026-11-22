package com.github.auties00.srtp;

import java.lang.foreign.MemorySegment;
import java.nio.ByteBuffer;
import java.nio.ReadOnlyBufferException;
import java.util.Arrays;
import java.util.Objects;

/**
 * A mutable view over a packet held in a byte array or a {@link ByteBuffer}.
 *
 * <p>SRTP is transformed in place: encryption and decryption never move the payload, and the only length
 * change is the authentication tag that protection appends and unprotection removes. A {@code SrtpPacket}
 * therefore wraps a backing store together with the {@code offset} and {@code length} of the live region,
 * and the transforms mutate that region directly.
 *
 * <p>Protection grows the packet by a fixed, precomputable amount (the authentication tag, plus the index
 * word for SRTCP), given by {@code protectionOverhead()} on the context or
 * {@link SrtpContextFactory#rtpProtectionOverhead()} and {@link SrtpContextFactory#rtcpProtectionOverhead()}.
 * The backing store must have room for it, so size it as {@code packetLength + overhead} when you allocate.
 * The transform then runs entirely in place: no allocation, no copy, and the backing store is never replaced.
 * Handing protection a buffer without that headroom is a programming error and raises an
 * {@link IllegalArgumentException} rather than silently reallocating.
 *
 * <p>A packet wrapping a {@link ByteBuffer} covers the buffer's remaining bytes, from its position to its limit,
 * and its spare room runs from the limit to the capacity. Every transform moves the buffer's limit to the end of
 * the transformed packet and leaves its position alone, so the buffer is ready to be written to a channel. A heap
 * buffer is transformed directly in its array. A direct buffer is transformed through a reusable array owned by
 * the crypto context, one bounded copy in and one out, because the JDK's AES intrinsics operate on arrays and its
 * own direct-buffer paths allocate a temporary array on every call; nothing is allocated per packet.
 *
 * <p>A {@code SrtpPacket} is not thread-safe. Like the crypto contexts that consume it, a single instance is
 * meant to be driven by one thread at a time.
 */
public final class SrtpPacket {
    private final byte[] buffer;
    private final ByteBuffer source;
    private final int offset;
    private int end;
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
        this.source = null;
        this.offset = offset;
        this.end = buffer.length;
        this.length = length;
    }

    /**
     * Wraps the remaining bytes of a buffer, heap or direct.
     *
     * <p>The live region runs from the buffer's position to its limit, and the bytes from its limit to its capacity
     * are the room protection may grow into. Transforms update the buffer's limit and never its position.
     *
     * @param buffer the backing buffer
     * @throws ReadOnlyBufferException if the buffer is read-only
     * @since 1.0.1
     */
    public SrtpPacket(ByteBuffer buffer) {
        Objects.requireNonNull(buffer, "buffer");
        if (buffer.isReadOnly()) {
            throw new ReadOnlyBufferException();
        }
        this.source = buffer;
        this.length = buffer.remaining();
        if (buffer.hasArray()) {
            this.buffer = buffer.array();
            this.offset = buffer.arrayOffset() + buffer.position();
            this.end = buffer.arrayOffset() + buffer.capacity();
        } else {
            this.buffer = null;
            this.offset = buffer.position();
            this.end = buffer.capacity();
        }
    }

    /**
     * {@return the backing array; a transform mutates it in place and never replaces it}
     *
     * @throws UnsupportedOperationException if the packet wraps a direct buffer, which has no array; see
     *                                       {@link #hasArray()}
     */
    public byte[] buffer() {
        if (buffer == null) {
            throw new UnsupportedOperationException("this SrtpPacket wraps a direct buffer, which has no array");
        }
        return buffer;
    }

    /**
     * {@return whether the packet is backed by an array, so that {@link #buffer()} and {@link #offset()} locate it}
     *
     * @since 1.0.1
     */
    public boolean hasArray() {
        return buffer != null;
    }

    /**
     * {@return the index of the first live byte: within {@link #buffer()} for an array-backed packet, the
     * buffer's position for a direct one}
     */
    public int offset() {
        return offset;
    }

    /** {@return the number of live bytes} */
    public int length() {
        return length;
    }

    /** {@return a fresh array holding a copy of the live region} */
    public byte[] toByteArray() {
        if (buffer != null) {
            return Arrays.copyOfRange(buffer, offset, offset + length);
        }
        var copy = new byte[length];
        source.duplicate().clear().get(offset, copy, 0, length);
        return copy;
    }

    /**
     * {@return a read-only {@link MemorySegment} view of the live region}
     *
     * <p>The segment shares the backing store, so it is a view rather than a copy: it reflects any later
     * transform of this packet, and being read-only it cannot mutate the packet through it. Pass
     * {@code segment.asByteBuffer()} to a {@link java.nio.channels.DatagramChannel} to write it out without
     * copying, or {@code segment.toArray(java.lang.foreign.ValueLayout.JAVA_BYTE)} for an independent array.
     */
    public MemorySegment toMemorySegment() {
        if (buffer != null) {
            return MemorySegment.ofArray(buffer).asSlice(offset, length).asReadOnly();
        }
        return MemorySegment.ofBuffer(source.duplicate().clear()).asSlice(offset, length).asReadOnly();
    }

    @Override
    public String toString() {
        return "SrtpPacket[offset=" + offset + ", length=" + length + ", capacity=" + end
                + (buffer == null ? ", direct" : "") + ']';
    }

    /** {@return the number of bytes the backing store holds from the first live byte on} */
    int capacity() {
        return end - offset;
    }

    /**
     * Replaces the live region with a copy of another packet's.
     *
     * @throws IllegalArgumentException if this packet's backing store cannot hold the other's live bytes
     */
    void copyFrom(SrtpPacket other) {
        var count = other.length;
        if (capacity() < count) {
            throw new IllegalArgumentException("SrtpPacket backing store is too small: " + count
                    + " byte(s) to copy but only " + capacity() + " are available");
        }
        setLength(count);
        if (buffer != null && other.buffer != null) {
            System.arraycopy(other.buffer, other.offset, buffer, offset, count);
        } else if (buffer != null) {
            other.source.get(other.offset, buffer, offset, count);
        } else if (other.buffer != null) {
            source.put(offset, other.buffer, other.offset, count);
        } else {
            source.put(offset, other.source, other.offset, count);
        }
    }

    /** {@return the number of spare bytes after the live region} */
    int tailroom() {
        return end - (offset + length);
    }

    /** {@return the wrapped direct buffer; only valid when {@link #hasArray()} is false} */
    ByteBuffer directBuffer() {
        return source;
    }

    /**
     * Verifies the backing store can hold {@code extra} more bytes after the live region.
     *
     * @throws IllegalArgumentException if there is not enough room; reserve the context's protection overhead
     *                                  as spare bytes when allocating the buffer to avoid this
     */
    void requireTailroom(int extra) {
        var available = tailroom();
        if (available < extra) {
            throw new IllegalArgumentException(
                    "SrtpPacket backing store is too small: protection needs " + extra
                            + " spare byte(s) after the packet but only " + available + " are available");
        }
    }

    /** Grows the live region by {@code delta} bytes; the caller must have reserved tailroom first. */
    void growLength(int delta) {
        setLength(length + delta);
    }

    /** Shrinks the live region by {@code delta} bytes. */
    void shrinkLength(int delta) {
        setLength(length - delta);
    }

    /** Resets an array-backed staging packet to {@code newLength} live bytes and {@code newEnd} usable bytes. */
    void restage(int newLength, int newEnd) {
        length = newLength;
        end = newEnd;
    }

    /** Sets the live length, moving the wrapped buffer's limit with it. */
    void setLength(int newLength) {
        length = newLength;
        if (source != null) {
            source.limit(source.position() + newLength);
        }
    }
}
