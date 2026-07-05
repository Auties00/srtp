package com.github.auties00.srtp.internal;

/**
 * Read-only helpers for the fixed part of an RTCP header (RFC 3550) as it appears inside SRTCP.
 */
public final class SrtcpUtils {
    /** The length of the RTCP header that is never encrypted: the first word plus the sender SSRC. */
    public static final int HEADER_LENGTH = 8;

    /** The length of the trailing word that carries the encryption flag and the SRTCP index. */
    public static final int INDEX_LENGTH = 4;

    /** The high bit of the SRTCP index word, set when the packet is encrypted. */
    public static final int ENCRYPTED_FLAG = 0x80000000;

    /** The mask that isolates the 31-bit SRTCP index from its word. */
    public static final int INDEX_MASK = 0x7FFFFFFF;

    private SrtcpUtils() {
    }

    /** {@return the 32-bit sender synchronization source, as an unsigned value} */
    public static long ssrc(byte[] buffer, int offset) {
        return RtpUtils.readUnsignedInt(buffer, offset + 4);
    }
}
