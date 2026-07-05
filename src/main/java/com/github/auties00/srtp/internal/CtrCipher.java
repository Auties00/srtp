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
 * simply exclusive-ored with the data in place. A single instance is reused across packets and re-keyed only
 * through its per-packet initialization vector, which the caller supplies. Instances are not thread-safe.
 */
public final class CtrCipher {
    private final Cipher cipher;
    private final SecretKeySpec key;

    public CtrCipher(byte[] keyBytes) {
        try {
            this.cipher = Cipher.getInstance("AES/CTR/NoPadding");
        } catch (GeneralSecurityException e) {
            throw new SrtpException("AES/CTR is not available", e);
        }
        this.key = new SecretKeySpec(keyBytes, "AES");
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
        try {
            cipher.update(buffer, offset, length, buffer, outputOffset);
        } catch (GeneralSecurityException e) {
            throw new SrtpException("AES/CTR transformation failed", e);
        }
    }

    /** Transforms the final region in place, completing the operation. */
    public void doFinal(byte[] buffer, int offset, int length, int outputOffset) {
        try {
            cipher.doFinal(buffer, offset, length, buffer, outputOffset);
        } catch (GeneralSecurityException e) {
            throw new SrtpException("AES/CTR transformation failed", e);
        }
    }
}
