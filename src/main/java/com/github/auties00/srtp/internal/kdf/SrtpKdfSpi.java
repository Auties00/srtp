package com.github.auties00.srtp.internal.kdf;

import javax.crypto.Cipher;
import javax.crypto.KDFParameters;
import javax.crypto.KDFSpi;
import javax.crypto.SecretKey;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.security.GeneralSecurityException;
import java.security.InvalidAlgorithmParameterException;
import java.security.spec.AlgorithmParameterSpec;

/**
 * The SRTP key-derivation function of RFC 3711, section 4.3, expressed as a {@link KDFSpi} so that it can be
 * used through the standard {@link javax.crypto.KDF} API.
 *
 * <p>The derivation is a pseudo-random function built on AES in counter mode: the master salt is placed in a
 * 16-byte block, the derivation label is exclusive-ored into byte seven of that block, and the block is used
 * as the counter-mode initialization vector for encrypting a run of zero bytes. The leading bytes of the
 * resulting keystream are the derived key. The same construction serves 128-, 192- and 256-bit master keys
 * and both the 112-bit (AES-CM) and 96-bit (AES-GCM) master salts.
 */
public final class SrtpKdfSpi extends KDFSpi {
    private static final int PRF_BLOCK = 16;
    private static final int LABEL_INDEX = 7;

    public SrtpKdfSpi(KDFParameters parameters) throws InvalidAlgorithmParameterException {
        super(parameters);
    }

    @Override
    protected KDFParameters engineGetParameters() {
        return null;
    }

    @Override
    protected SecretKey engineDeriveKey(String algorithm, AlgorithmParameterSpec derivationSpec)
            throws InvalidAlgorithmParameterException {
        return new SecretKeySpec(engineDeriveData(derivationSpec), algorithm);
    }

    @Override
    protected byte[] engineDeriveData(AlgorithmParameterSpec derivationSpec)
            throws InvalidAlgorithmParameterException {
        if (!(derivationSpec instanceof SrtpKdfParameterSpec(
                var masterKey, var salt, var label, var length, var derivationIndex))) {
            throw new InvalidAlgorithmParameterException("expected an SrtpKdfParameterSpec");
        }
        if (salt.length > PRF_BLOCK) {
            throw new InvalidAlgorithmParameterException("master salt is too long");
        }
        try {
            var iv = new byte[PRF_BLOCK];
            System.arraycopy(salt, 0, iv, 0, salt.length);
            iv[LABEL_INDEX] ^= (byte) label;
            // fold the 48-bit derivation index r into the key identifier (zero when the rate is zero)
            iv[8] ^= (byte) (derivationIndex >>> 40);
            iv[9] ^= (byte) (derivationIndex >>> 32);
            iv[10] ^= (byte) (derivationIndex >>> 24);
            iv[11] ^= (byte) (derivationIndex >>> 16);
            iv[12] ^= (byte) (derivationIndex >>> 8);
            iv[13] ^= (byte) derivationIndex;

            var cipher = Cipher.getInstance("AES/CTR/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(masterKey, "AES"),
                    new IvParameterSpec(iv));
            return cipher.doFinal(new byte[length]);
        } catch (GeneralSecurityException e) {
            throw new InvalidAlgorithmParameterException("SRTP key derivation failed", e);
        }
    }
}
