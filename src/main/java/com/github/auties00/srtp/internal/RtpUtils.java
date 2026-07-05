package com.github.auties00.srtp.internal;

import java.lang.invoke.MethodHandles;
import java.lang.invoke.VarHandle;
import java.nio.ByteOrder;

/**
 * Read-only helpers for parsing the fixed and variable parts of an RTP header (RFC 3550).
 *
 * <p>Multi-byte fields are read and written through big-endian {@link VarHandle} views over the byte array.
 * The JIT lowers each access to a single (byte-swapped where needed) machine load or store, rather than the
 * four shift-and-combine operations a hand-rolled version would emit. The plain {@code get}/{@code set} access
 * modes used here place no alignment requirement on the offset, which matters because a packet can sit at any
 * position in its buffer.
 */
public final class RtpUtils {
    /** The length of the fixed RTP header, before any CSRC list or header extension. */
    public static final int FIXED_HEADER_LENGTH = 12;

    /** The one-byte header-extension profile of RFC 8285. */
    public static final int PROFILE_ONE_BYTE = 0xBEDE;
    /** The two-byte header-extension profile of RFC 8285 (matched on its top twelve bits). */
    public static final int PROFILE_TWO_BYTE = 0x1000;
    /** The cryptex one-byte profile marker (RFC 9335). */
    public static final int CRYPTEX_ONE_BYTE = 0xC0DE;
    /** The cryptex two-byte profile marker (RFC 9335). */
    public static final int CRYPTEX_TWO_BYTE = 0xC2DE;

    private static final VarHandle SHORT_VIEW =
            MethodHandles.byteArrayViewVarHandle(short[].class, ByteOrder.BIG_ENDIAN);
    private static final VarHandle INT_VIEW =
            MethodHandles.byteArrayViewVarHandle(int[].class, ByteOrder.BIG_ENDIAN);

    private RtpUtils() {
    }

    /** {@return the 16-bit sequence number} */
    public static int sequenceNumber(byte[] buffer, int offset) {
        return Short.toUnsignedInt((short) SHORT_VIEW.get(buffer, offset + 2));
    }

    /** {@return the 32-bit synchronization source, as an unsigned value} */
    public static long ssrc(byte[] buffer, int offset) {
        return readUnsignedInt(buffer, offset + 8);
    }

    /**
     * Computes the total header length, including the CSRC list and any header extension.
     *
     * @return the header length in bytes, or {@code -1} if the buffer is too short to hold the header it
     * describes
     */
    public static int headerLength(byte[] buffer, int offset, int length) {
        if (length < FIXED_HEADER_LENGTH) {
            return -1;
        }
        var csrcCount = buffer[offset] & 0x0F;
        var headerLength = FIXED_HEADER_LENGTH + 4 * csrcCount;
        var hasExtension = (buffer[offset] & 0x10) != 0;
        if (hasExtension) {
            if (length < headerLength + 4) {
                return -1;
            }
            var extensionWords = Short.toUnsignedInt((short) SHORT_VIEW.get(buffer, offset + headerLength + 2));
            headerLength += 4 + 4 * extensionWords;
        }
        return headerLength <= length ? headerLength : -1;
    }

    /** {@return the big-endian 32-bit value at {@code index}, as an unsigned value} */
    public static long readUnsignedInt(byte[] buffer, int index) {
        return Integer.toUnsignedLong((int) INT_VIEW.get(buffer, index));
    }

    /** {@return the big-endian 32-bit value at {@code index}} */
    public static int readInt(byte[] buffer, int index) {
        return (int) INT_VIEW.get(buffer, index);
    }

    /** Writes {@code value} as a big-endian 32-bit integer at {@code index}. */
    public static void writeInt(byte[] buffer, int index, int value) {
        INT_VIEW.set(buffer, index, value);
    }

    /** {@return the big-endian 16-bit value at {@code index}} */
    public static int readShort(byte[] buffer, int index) {
        return Short.toUnsignedInt((short) SHORT_VIEW.get(buffer, index));
    }

    /** Writes {@code value} as a big-endian 16-bit integer at {@code index}. */
    public static void writeShort(byte[] buffer, int index, int value) {
        SHORT_VIEW.set(buffer, index, (short) value);
    }

    /** {@return the number of CSRC identifiers named in the header} */
    public static int csrcCount(byte[] buffer, int offset) {
        return buffer[offset] & 0x0F;
    }

    /** {@return whether the header carries an extension (its X bit is set)} */
    public static boolean hasExtension(byte[] buffer, int offset) {
        return (buffer[offset] & 0x10) != 0;
    }

    /** Rewrites the header-extension profile at {@code extensionOffset} to its cryptex marker (RFC 9335). */
    public static void toCryptexProfile(byte[] buffer, int extensionOffset) {
        var profile = readShort(buffer, extensionOffset);
        if (profile == PROFILE_ONE_BYTE) {
            writeShort(buffer, extensionOffset, CRYPTEX_ONE_BYTE);
        } else if ((profile & 0xFFF0) == PROFILE_TWO_BYTE) {
            writeShort(buffer, extensionOffset, CRYPTEX_TWO_BYTE);
        }
    }

    /** Restores the cryptex profile marker at {@code extensionOffset} to the standard RFC 8285 profile. */
    public static void fromCryptexProfile(byte[] buffer, int extensionOffset) {
        var profile = readShort(buffer, extensionOffset);
        if (profile == CRYPTEX_ONE_BYTE) {
            writeShort(buffer, extensionOffset, PROFILE_ONE_BYTE);
        } else if (profile == CRYPTEX_TWO_BYTE) {
            writeShort(buffer, extensionOffset, PROFILE_TWO_BYTE);
        }
    }
}
