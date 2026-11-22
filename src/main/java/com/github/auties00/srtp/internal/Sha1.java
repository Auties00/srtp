package com.github.auties00.srtp.internal;

import java.lang.invoke.MethodHandles;
import java.lang.invoke.VarHandle;
import java.nio.ByteOrder;
import java.util.Arrays;

/**
 * The SHA-1 compression function (FIPS 180-4) over a five-word chaining state the caller owns, so a state that has
 * absorbed a key-dependent prefix can be saved once and restored per message by copying five {@code int}s.
 *
 * <p>The JDK's {@link java.security.MessageDigest} cannot be restarted from a saved state without cloning it, and a
 * clone allocates. This class exists so {@link HmacAuthenticator} can keep the HMAC inner and outer states after
 * the padded keys and run each packet without absorbing the pads again and without allocating. Instances hold a
 * reusable message schedule and are not thread-safe.
 *
 * @spec https://csrc.nist.gov/pubs/fips/180-4/upd1/final FIPS 180-4: Secure Hash Standard (SHS)
 */
final class Sha1 {
    /** The block length in bytes. */
    static final int BLOCK_LENGTH = 64;

    /** The digest length in bytes. */
    static final int DIGEST_LENGTH = 20;

    private static final VarHandle INT = MethodHandles.byteArrayViewVarHandle(int[].class, ByteOrder.BIG_ENDIAN);
    private static final VarHandle LONG = MethodHandles.byteArrayViewVarHandle(long[].class, ByteOrder.BIG_ENDIAN);

    /** The last 16 words of the message schedule of the block being compressed. */
    private final int[] schedule = new int[16];

    /**
     * Sets {@code state} to the initial hash value of FIPS 180-4 section 5.3.1.
     *
     * @param state the five-word chaining state
     */
    static void initialize(int[] state) {
        state[0] = 0x67452301;
        state[1] = 0xEFCDAB89;
        state[2] = 0x98BADCFE;
        state[3] = 0x10325476;
        state[4] = 0xC3D2E1F0;
    }

    /**
     * Absorbs one 64-byte block into {@code state}.
     *
     * @param state  the five-word chaining state, updated in place
     * @param input  the array holding the block
     * @param offset the index of the block's first byte
     */
    void compress(int[] state, byte[] input, int offset) {
        var w = schedule;
        var a = state[0];
        var b = state[1];
        var c = state[2];
        var d = state[3];
        var e = state[4];
        for (var i = 0; i < 16; i++) {
            var word = (int) INT.get(input, offset + 4 * i);
            w[i] = word;
            var t = Integer.rotateLeft(a, 5) + (d ^ (b & (c ^ d))) + e + word + 0x5A827999;
            e = d;
            d = c;
            c = Integer.rotateLeft(b, 30);
            b = a;
            a = t;
        }
        for (var i = 16; i < 20; i++) {
            var word = next(w, i);
            var t = Integer.rotateLeft(a, 5) + (d ^ (b & (c ^ d))) + e + word + 0x5A827999;
            e = d;
            d = c;
            c = Integer.rotateLeft(b, 30);
            b = a;
            a = t;
        }
        for (var i = 20; i < 40; i++) {
            var word = next(w, i);
            var t = Integer.rotateLeft(a, 5) + (b ^ c ^ d) + e + word + 0x6ED9EBA1;
            e = d;
            d = c;
            c = Integer.rotateLeft(b, 30);
            b = a;
            a = t;
        }
        for (var i = 40; i < 60; i++) {
            var word = next(w, i);
            var t = Integer.rotateLeft(a, 5) + ((b & c) | (d & (b | c))) + e + word + 0x8F1BBCDC;
            e = d;
            d = c;
            c = Integer.rotateLeft(b, 30);
            b = a;
            a = t;
        }
        for (var i = 60; i < 80; i++) {
            var word = next(w, i);
            var t = Integer.rotateLeft(a, 5) + (b ^ c ^ d) + e + word + 0xCA62C1D6;
            e = d;
            d = c;
            c = Integer.rotateLeft(b, 30);
            b = a;
            a = t;
        }
        state[0] += a;
        state[1] += b;
        state[2] += c;
        state[3] += d;
        state[4] += e;
    }

    /** Computes schedule word {@code i}, at least 16, over the 16-word window {@code w}, and stores it there. */
    private static int next(int[] w, int i) {
        var word = Integer.rotateLeft(w[(i - 3) & 15] ^ w[(i - 8) & 15] ^ w[(i - 14) & 15] ^ w[i & 15], 1);
        w[i & 15] = word;
        return word;
    }

    /**
     * Pads the final partial block held in {@code block} and absorbs it, completing the hash of a message of
     * {@code totalLength} bytes; one or two compressions.
     *
     * @param state       the five-word chaining state, updated in place
     * @param block       a 64-byte array whose first {@code used} bytes are the message's last bytes; overwritten
     * @param used        the number of message bytes in {@code block}, below 64
     * @param totalLength the length of the whole message in bytes, every absorbed block included
     */
    void finish(int[] state, byte[] block, int used, long totalLength) {
        block[used++] = (byte) 0x80;
        if (used > BLOCK_LENGTH - 8) {
            Arrays.fill(block, used, BLOCK_LENGTH, (byte) 0);
            compress(state, block, 0);
            used = 0;
        }
        Arrays.fill(block, used, BLOCK_LENGTH - 8, (byte) 0);
        LONG.set(block, BLOCK_LENGTH - 8, totalLength << 3);
        compress(state, block, 0);
    }

    /**
     * Writes {@code state} big-endian as the 20-byte digest.
     *
     * @param state  the five-word chaining state of a finished hash
     * @param output the destination
     * @param offset the index of the digest's first byte
     */
    static void write(int[] state, byte[] output, int offset) {
        for (var i = 0; i < 5; i++) {
            INT.set(output, offset + 4 * i, state[i]);
        }
    }

    /** Overwrites the message schedule, which holds words derived from the last block, with zeros. */
    void destroy() {
        Arrays.fill(schedule, 0);
    }
}
