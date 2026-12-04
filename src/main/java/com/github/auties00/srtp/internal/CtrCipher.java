package com.github.auties00.srtp.internal;

import com.github.auties00.srtp.SrtpException;

import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.security.GeneralSecurityException;

/**
 * AES in counter mode, the confidentiality transform of RFC 3711.
 *
 * <p>Counter mode is a stream cipher, so the same operation both encrypts and decrypts: the keystream is
 * simply exclusive-ored with the data. A single instance is reused across packets and re-keyed only through its
 * per-packet initialization vector, which the caller supplies. Instances are not thread-safe.
 *
 * <p>The JDK's counter mode copies its whole input to a fresh array when the output overlaps it, which an
 * in-place transform always does. This class therefore transforms into a reusable scratch array and copies the
 * result back: the copy is cheaper than the allocation it replaces, and the transform keeps using the JDK's
 * pipelined AES-CTR intrinsic.
 */
public final class CtrCipher {
    private static final int MIN_SCRATCH = 2048;

    private final Cipher cipher;
    private final AesKey key;
    private byte[] scratch = new byte[MIN_SCRATCH];

    public CtrCipher(byte[] keyBytes) {
        try {
            this.cipher = Cipher.getInstance("AES/CTR/NoPadding");
        } catch (GeneralSecurityException e) {
            throw new SrtpException("AES/CTR is not available", e);
        }
        this.key = new AesKey(keyBytes);
    }

    /**
     * Transforms {@code length} bytes of {@code buffer} starting at {@code offset}, in place, in one shot.
     *
     * @param iv     the 16-byte counter-mode initialization vector
     * @param buffer the data to transform
     * @param offset the index of the first byte to transform
     * @param length the number of bytes to transform
     */
    public void process(byte[] iv, byte[] buffer, int offset, int length) {
        init(iv);
        doFinal(buffer, offset, length, offset);
    }

    /**
     * Transforms {@code length} bytes of {@code input} starting at {@code inputOffset} into {@code output} at
     * {@code outputOffset}, in one shot. The two regions must not overlap: the transform then reads and writes them
     * directly, with neither the JDK's copy of an overlapping input nor this class's scratch copy.
     *
     * @param iv           the 16-byte counter-mode initialization vector
     * @param input        the data to transform
     * @param inputOffset  the index of the first byte to transform
     * @param length       the number of bytes to transform
     * @param output       where the result goes
     * @param outputOffset the index of the first byte of the result
     */
    public void process(byte[] iv, byte[] input, int inputOffset, int length, byte[] output, int outputOffset) {
        init(iv);
        try {
            cipher.doFinal(input, inputOffset, length, output, outputOffset);
        } catch (GeneralSecurityException e) {
            throw new SrtpException("AES/CTR transformation failed", e);
        }
    }

    /** Begins a transformation with the given initialization vector. */
    public void init(byte[] iv) {
        try {
            cipher.init(Cipher.ENCRYPT_MODE, key, new IvParameterSpec(iv));
        } catch (GeneralSecurityException e) {
            throw new SrtpException("AES/CTR initialization failed", e);
        }
    }

    /**
     * Transforms an intermediate region in place, keeping the keystream continuous with the next call. Used
     * to span the two encrypted parts of a cryptex packet across the cleartext extension header between them.
     */
    public void update(byte[] buffer, int offset, int length, int outputOffset) {
        if (length == 0) {
            return;
        }
        var output = scratch(length);
        try {
            cipher.update(buffer, offset, length, output, 0);
        } catch (GeneralSecurityException e) {
            throw new SrtpException("AES/CTR transformation failed", e);
        }
        System.arraycopy(output, 0, buffer, outputOffset, length);
    }

    /** Transforms the final region in place, completing the operation. */
    public void doFinal(byte[] buffer, int offset, int length, int outputOffset) {
        var output = scratch(length);
        try {
            cipher.doFinal(buffer, offset, length, output, 0);
        } catch (GeneralSecurityException e) {
            throw new SrtpException("AES/CTR transformation failed", e);
        }
        System.arraycopy(output, 0, buffer, outputOffset, length);
    }

    /**
     * Wipes the key, and the cipher's expanded copy of it by re-keying the cipher with zeros; the cipher cannot be
     * used afterwards.
     */
    public void destroy() {
        if (key.isDestroyed()) {
            return;
        }
        try {
            cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(new byte[key.length()], "AES"),
                    new IvParameterSpec(new byte[16]));
        } catch (GeneralSecurityException ignored) {
            // the key is wiped below either way
        }
        key.destroy();
    }

    private byte[] scratch(int length) {
        if (scratch.length < length) {
            scratch = new byte[Math.max(length, scratch.length * 2)];
        }
        return scratch;
    }
}
