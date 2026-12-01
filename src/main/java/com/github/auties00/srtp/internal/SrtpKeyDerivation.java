package com.github.auties00.srtp.internal;

import com.github.auties00.srtp.SrtpException;
import com.github.auties00.srtp.SrtpPolicy;

import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.security.GeneralSecurityException;

/**
 * Derives the RTP and RTCP {@link SessionKeys} from a master key and salt, using the SRTP key-derivation
 * function of RFC 3711, section 4.3.
 *
 * <p>The derivation is a pseudo-random function built on AES in counter mode: the master salt is placed in a
 * 16-byte block, the derivation label is exclusive-ored into byte seven of that block and the derivation index
 * into bytes eight to thirteen, and the block is used as the counter-mode initialization vector for encrypting
 * a run of zero bytes. The leading bytes of the resulting keystream are the derived key. The same construction
 * serves 128-, 192- and 256-bit master keys and both the 112-bit (AES-CM) and 96-bit (AES-GCM) master salts.
 * The AES cipher comes from the platform providers: a {@code javax.crypto} engine served by a provider of this
 * unsigned jar would be refused by JDK builds that only accept signed JCE providers.
 *
 * <p>The RFC 3711 labels are fixed: {@code 0}, {@code 1}, {@code 2} select the RTP encryption, authentication
 * and salt keys; {@code 3}, {@code 4}, {@code 5} select the RTCP ones. Derivation happens once per master
 * key, at session set-up, so it is deliberately kept simple rather than micro-optimized.
 */
public final class SrtpKeyDerivation {
    private static final byte LABEL_RTP_ENCRYPTION = 0x00;
    private static final byte LABEL_RTP_AUTHENTICATION = 0x01;
    private static final byte LABEL_RTP_SALT = 0x02;
    private static final byte LABEL_RTCP_ENCRYPTION = 0x03;
    private static final byte LABEL_RTCP_AUTHENTICATION = 0x04;
    private static final byte LABEL_RTCP_SALT = 0x05;

    private static final int PRF_BLOCK = 16;
    private static final int LABEL_INDEX = 7;

    private static final byte[] EMPTY = new byte[0];

    private SrtpKeyDerivation() {
    }

    /** Derives the session keys used to protect RTP. */
    public static SessionKeys deriveRtp(byte[] masterKey, byte[] masterSalt, SrtpPolicy policy) {
        return deriveRtp(masterKey, masterSalt, policy, 0);
    }

    /** Derives the RTP session keys for derivation interval {@code r} (RFC 3711 section 4.3.1). */
    public static SessionKeys deriveRtp(byte[] masterKey, byte[] masterSalt, SrtpPolicy policy,
                                        long derivationIndex) {
        return derive(masterKey, masterSalt, policy,
                LABEL_RTP_ENCRYPTION, LABEL_RTP_AUTHENTICATION, LABEL_RTP_SALT, derivationIndex);
    }

    /** Derives the session keys used to protect RTCP, for the first derivation interval. */
    public static SessionKeys deriveRtcp(byte[] masterKey, byte[] masterSalt, SrtpPolicy policy) {
        return deriveRtcp(masterKey, masterSalt, policy, 0);
    }

    /** Derives the RTCP session keys for derivation interval {@code r} (RFC 3711 section 4.3.1). */
    public static SessionKeys deriveRtcp(byte[] masterKey, byte[] masterSalt, SrtpPolicy policy,
                                         long derivationIndex) {
        return derive(masterKey, masterSalt, policy,
                LABEL_RTCP_ENCRYPTION, LABEL_RTCP_AUTHENTICATION, LABEL_RTCP_SALT, derivationIndex);
    }

    private static SessionKeys derive(byte[] masterKey, byte[] masterSalt, SrtpPolicy policy,
                                      byte encryptionLabel, byte authenticationLabel, byte saltLabel,
                                      long derivationIndex) {
        if (masterSalt.length > PRF_BLOCK) {
            throw new SrtpException("SRTP key derivation failed: master salt is too long");
        }
        try {
            var cipher = Cipher.getInstance("AES/CTR/NoPadding");
            var key = new SecretKeySpec(masterKey, "AES");
            var encryptionKey = deriveOne(cipher, key, masterSalt, encryptionLabel,
                    policy.encryptionKeyLength(), derivationIndex);
            var authenticationKey = deriveOne(cipher, key, masterSalt, authenticationLabel,
                    policy.authenticationKeyLength(), derivationIndex);
            var salt = deriveOne(cipher, key, masterSalt, saltLabel, policy.saltLength(), derivationIndex);
            return new SessionKeys(encryptionKey, authenticationKey, salt);
        } catch (GeneralSecurityException e) {
            throw new SrtpException("SRTP key derivation failed", e);
        }
    }

    private static byte[] deriveOne(Cipher cipher, SecretKeySpec masterKey, byte[] masterSalt, byte label,
                                    int length, long derivationIndex) throws GeneralSecurityException {
        if (length <= 0) {
            return EMPTY;
        }
        var iv = new byte[PRF_BLOCK];
        System.arraycopy(masterSalt, 0, iv, 0, masterSalt.length);
        iv[LABEL_INDEX] ^= label;
        // fold the 48-bit derivation index r into the key identifier (zero when the rate is zero)
        iv[8] ^= (byte) (derivationIndex >>> 40);
        iv[9] ^= (byte) (derivationIndex >>> 32);
        iv[10] ^= (byte) (derivationIndex >>> 24);
        iv[11] ^= (byte) (derivationIndex >>> 16);
        iv[12] ^= (byte) (derivationIndex >>> 8);
        iv[13] ^= (byte) derivationIndex;
        cipher.init(Cipher.ENCRYPT_MODE, masterKey, new IvParameterSpec(iv));
        return cipher.doFinal(new byte[length]);
    }
}
