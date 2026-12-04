package com.github.auties00.srtp.internal;

import com.github.auties00.srtp.SrtpException;

import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;
import java.security.GeneralSecurityException;
import java.util.Arrays;

/**
 * AES in f8 mode, the alternative confidentiality transform of RFC 3711 (section 4.1.2).
 *
 * <p>Like counter mode, f8 is a stream cipher, so the same operation encrypts and decrypts. The keystream is
 * built from single-block AES: the initialization vector is first masked-key encrypted to yield {@code IV'},
 * then each keystream block is {@code S(j) = E(k_e, IV' XOR j XOR S(j-1))} with {@code S(-1) = 0}. The mask is
 * the session salt padded to the key length with {@code 0x55} bytes. Both encryptions use the JDK's own
 * {@code AES/ECB/NoPadding}, each keyed once at construction, so a packet allocates nothing. A single instance
 * is reused across packets and re-keyed only through the per-packet initialization vector. Instances are not
 * thread-safe.
 */
public final class F8Cipher {
    private final Cipher ecb;
    private final Cipher maskedEcb;
    private final byte[] ivPrime = new byte[16];
    private final byte[] block = new byte[16];
    private final byte[] previous = new byte[16];
    private final int keyLength;
    private boolean destroyed;

    public F8Cipher(byte[] encryptionKey, byte[] salt) {
        this.keyLength = encryptionKey.length;
        var masked = encryptionKey.clone();
        for (var i = 0; i < masked.length; i++) {
            masked[i] ^= i < salt.length ? salt[i] : 0x55;
        }
        try {
            this.ecb = Cipher.getInstance("AES/ECB/NoPadding");
            this.ecb.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(encryptionKey, "AES"));
            this.maskedEcb = Cipher.getInstance("AES/ECB/NoPadding");
            this.maskedEcb.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(masked, "AES"));
        } catch (GeneralSecurityException e) {
            throw new SrtpException("AES/ECB is not available", e);
        } finally {
            Arrays.fill(masked, (byte) 0);
        }
    }

    /**
     * Transforms {@code length} bytes of {@code buffer} starting at {@code offset}, in place.
     *
     * @param iv     the 16-byte f8 initialization vector
     * @param buffer the data to transform
     * @param offset the index of the first byte to transform
     * @param length the number of bytes to transform
     */
    public void process(byte[] iv, byte[] buffer, int offset, int length) {
        if (destroyed) {
            throw new IllegalStateException("the key was destroyed");
        }
        try {
            maskedEcb.update(iv, 0, 16, ivPrime, 0);
            Arrays.fill(previous, (byte) 0);
            var blockIndex = 0;
            var position = offset;
            var remaining = length;
            while (remaining > 0) {
                for (var i = 0; i < 16; i++) {
                    block[i] = (byte) (ivPrime[i] ^ previous[i]);
                }
                block[15] ^= (byte) blockIndex;
                block[14] ^= (byte) (blockIndex >>> 8);
                block[13] ^= (byte) (blockIndex >>> 16);
                block[12] ^= (byte) (blockIndex >>> 24);
                ecb.update(block, 0, 16, previous, 0);
                var n = Math.min(16, remaining);
                for (var i = 0; i < n; i++) {
                    buffer[position + i] ^= previous[i];
                }
                position += n;
                remaining -= n;
                blockIndex++;
            }
        } catch (GeneralSecurityException e) {
            throw new SrtpException("AES-f8 transformation failed", e);
        }
    }

    /**
     * Wipes the expanded keys of both block ciphers by re-keying them with zeros, and the keystream state; the
     * cipher cannot be used afterwards.
     */
    public void destroy() {
        if (destroyed) {
            return;
        }
        destroyed = true;
        var zero = new SecretKeySpec(new byte[keyLength], "AES");
        try {
            ecb.init(Cipher.ENCRYPT_MODE, zero);
            maskedEcb.init(Cipher.ENCRYPT_MODE, zero);
        } catch (GeneralSecurityException ignored) {
            // the keystream state is wiped below either way
        }
        Arrays.fill(ivPrime, (byte) 0);
        Arrays.fill(block, (byte) 0);
        Arrays.fill(previous, (byte) 0);
    }
}
