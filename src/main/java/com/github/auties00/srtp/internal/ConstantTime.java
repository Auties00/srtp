package com.github.auties00.srtp.internal;

/**
 * Constant-time comparison of byte regions.
 */
public final class ConstantTime {
    private ConstantTime() {
    }

    /**
     * Compares {@code length} bytes of the two arrays, starting at the given offsets, in time that depends
     * only on {@code length} and not on where, or whether, the bytes differ.
     *
     * <p>Verifying an authentication tag with an ordinary short-circuiting comparison would leak, through how
     * long it runs, the number of leading bytes that matched. That is enough for an attacker to recover a
     * valid tag one byte at a time and forge packets. This comparison examines every byte regardless, so its
     * timing reveals nothing about the contents.
     *
     * @return {@code true} if the two regions are equal
     */
    public static boolean equals(byte[] a, int aOffset, byte[] b, int bOffset, int length) {
        var result = 0;
        for (var i = 0; i < length; i++) {
            result |= a[aOffset + i] ^ b[bOffset + i];
        }
        return result == 0;
    }
}
