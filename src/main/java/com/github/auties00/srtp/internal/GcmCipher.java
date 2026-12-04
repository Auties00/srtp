package com.github.auties00.srtp.internal;

import com.github.auties00.srtp.SrtpException;

import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.security.GeneralSecurityException;
import java.security.InvalidAlgorithmParameterException;

/**
 * AES in Galois/Counter mode, the authenticated-encryption transform of RFC 7714.
 *
 * <p>GCM binds the ciphertext, the authentication tag and the associated data together. Because SRTP and
 * SRTCP build their associated data from two non-adjacent regions (the header and the trailing index word),
 * the class exposes the operation in steps: initialize, feed the associated data in one or more calls, then
 * finish. A single instance is reused across packets and re-keyed only through its per-packet initialization
 * vector. Instances are not thread-safe.
 *
 * <p>The JDK rebuilds its GCM engine (the counter, the GHASH state and its subkey table) on every
 * {@code init}, so each packet leaves about 1 KB of short-lived garbage in each direction; neither the
 * {@code ByteBuffer} overloads nor an out-of-place call avoid it. The class keeps the JDK engine anyway: its
 * GHASH runs on the carry-less multiply intrinsic, which plain Java cannot reach. An allocation-free
 * replacement (the JDK's AES block cipher for the keystream plus a table-driven or constant-time GHASH in
 * Java) costs two to seven times the CPU of the whole JDK operation for a 1,200-byte packet, while the young
 * collections that reclaim the garbage cost under one percent of it. Revisit this only if the JDK gains a
 * reusable GCM engine or a carry-less multiply the JIT intrinsifies.
 */
public final class GcmCipher {
    /** The number of extra bytes GCM appends to the ciphertext: the authentication tag. */
    public static final int TAG_LENGTH = 16;

    private static final int GCM_IV_LENGTH = 12;

    private final Cipher cipher;
    private final AesKey key;

    public GcmCipher(byte[] keyBytes) {
        try {
            this.cipher = Cipher.getInstance("AES/GCM/NoPadding");
        } catch (GeneralSecurityException e) {
            throw new SrtpException("AES/GCM is not available", e);
        }
        this.key = new AesKey(keyBytes);
    }

    /** Begins an encryption with the given initialization vector, whose first twelve bytes are used. */
    public void initEncrypt(byte[] iv) {
        init(Cipher.ENCRYPT_MODE, iv);
    }

    /** Begins a decryption with the given initialization vector, whose first twelve bytes are used. */
    public void initDecrypt(byte[] iv) {
        init(Cipher.DECRYPT_MODE, iv);
    }

    private void init(int mode, byte[] iv) {
        var spec = new GCMParameterSpec(TAG_LENGTH * 8, iv, 0, GCM_IV_LENGTH);
        try {
            cipher.init(mode, key, spec);
        } catch (InvalidAlgorithmParameterException e) {
            if (mode != Cipher.ENCRYPT_MODE) {
                throw new SrtpException("AES/GCM initialization failed", e);
            }
            // The JDK refuses to encrypt twice in a row under the same key and nonce. The context only gets here when
            // its policy allows repeating an index, which a sender does to retransmit the same packet: the same
            // nonce over the same input yields the same output, so the nonce is re-armed through a different one.
            try {
                var other = java.util.Arrays.copyOf(iv, GCM_IV_LENGTH);
                other[0] ^= 1;
                cipher.init(mode, key, new GCMParameterSpec(TAG_LENGTH * 8, other));
                cipher.init(mode, key, spec);
            } catch (GeneralSecurityException retry) {
                throw new SrtpException("AES/GCM initialization failed", retry);
            }
        } catch (GeneralSecurityException e) {
            throw new SrtpException("AES/GCM initialization failed", e);
        }
    }

    /** Feeds a region of associated (authenticated but not encrypted) data. */
    public void updateAssociatedData(byte[] buffer, int offset, int length) {
        cipher.updateAAD(buffer, offset, length);
    }

    /**
     * Finishes the operation, reading {@code inputLength} bytes of {@code input} at {@code inputOffset} and writing
     * the result into {@code output} at {@code outputOffset}; the two regions must not overlap.
     *
     * @return the number of bytes written, or {@code -1} if a decryption failed authentication
     */
    public int doFinal(byte[] input, int inputOffset, int inputLength, byte[] output, int outputOffset) {
        try {
            return cipher.doFinal(input, inputOffset, inputLength, output, outputOffset);
        } catch (AEADBadTagException e) {
            return -1;
        } catch (GeneralSecurityException e) {
            throw new SrtpException("AES/GCM transformation failed", e);
        }
    }

    /**
     * Finishes the operation, reading {@code inputLength} bytes at {@code inputOffset} and writing the result
     * at {@code outputOffset} in the same buffer.
     *
     * @return the number of bytes written, or {@code -1} if a decryption failed authentication
     */
    public int doFinal(byte[] buffer, int inputOffset, int inputLength, int outputOffset) {
        try {
            return cipher.doFinal(buffer, inputOffset, inputLength, buffer, outputOffset);
        } catch (AEADBadTagException e) {
            return -1;
        } catch (GeneralSecurityException e) {
            throw new SrtpException("AES/GCM transformation failed", e);
        }
    }

    /**
     * Wipes the key, and the cipher's expanded and retained copies of it by re-keying the cipher with zeros for an
     * encryption, which replaces the key the JDK keeps to refuse a repeated nonce; the cipher cannot be used
     * afterwards.
     */
    public void destroy() {
        if (key.isDestroyed()) {
            return;
        }
        try {
            cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(new byte[key.length()], "AES"),
                    new GCMParameterSpec(TAG_LENGTH * 8, new byte[GCM_IV_LENGTH]));
        } catch (GeneralSecurityException ignored) {
            // the key is wiped below either way
        }
        key.destroy();
    }
}
