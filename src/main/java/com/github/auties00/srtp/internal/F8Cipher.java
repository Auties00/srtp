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
 * {@code AES/ECB/NoPadding}; there is no native code. A single instance is reused across packets and re-keyed
 * only through the per-packet initialization vector. Instances are not thread-safe.
 */
public final class F8Cipher {
    private final Cipher ecb;
    private final SecretKeySpec key;
    private final SecretKeySpec maskedKey;
    private final byte[] ivPrime = new byte[16];
    private final byte[] block = new byte[16];
    private final byte[] previous = new byte[16];

    public F8Cipher(byte[] encryptionKey, byte[] salt) {
        try {
            this.ecb = Cipher.getInstance("AES/ECB/NoPadding");
        } catch (GeneralSecurityException e) {
            throw new SrtpException("AES/ECB is not available", e);
        }
        this.key = new SecretKeySpec(encryptionKey, "AES");
        var masked = encryptionKey.clone();
        for (var i = 0; i < masked.length; i++) {
            masked[i] ^= i < salt.length ? salt[i] : 0x55;
        }
        this.maskedKey = new SecretKeySpec(masked, "AES");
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
        try {
            ecb.init(Cipher.ENCRYPT_MODE, maskedKey);
            ecb.doFinal(iv, 0, 16, ivPrime, 0);

            ecb.init(Cipher.ENCRYPT_MODE, key);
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
                ecb.doFinal(block, 0, 16, previous, 0);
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
}
