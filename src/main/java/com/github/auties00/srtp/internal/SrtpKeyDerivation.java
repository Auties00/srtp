package com.github.auties00.srtp.internal;

import com.github.auties00.srtp.SrtpException;
import com.github.auties00.srtp.SrtpPolicy;
import com.github.auties00.srtp.internal.kdf.SrtpKdfParameterSpec;
import com.github.auties00.srtp.internal.kdf.SrtpKdfProvider;

import javax.crypto.KDF;
import java.security.GeneralSecurityException;

/**
 * Derives the RTP and RTCP {@link SessionKeys} from a master key and salt, using the SRTP key-derivation
 * function through the standard {@link KDF} API.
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
        try {
            var kdf = KDF.getInstance("SRTPKDF", SrtpKdfProvider.INSTANCE);
            var encryptionKey = deriveOne(kdf, masterKey, masterSalt, encryptionLabel,
                    policy.encryptionKeyLength(), derivationIndex);
            var authenticationKey = deriveOne(kdf, masterKey, masterSalt, authenticationLabel,
                    policy.authenticationKeyLength(), derivationIndex);
            var salt = deriveOne(kdf, masterKey, masterSalt, saltLabel, policy.saltLength(), derivationIndex);
            return new SessionKeys(encryptionKey, authenticationKey, salt);
        } catch (GeneralSecurityException e) {
            throw new SrtpException("SRTP key derivation failed", e);
        }
    }

    private static byte[] deriveOne(KDF kdf, byte[] masterKey, byte[] masterSalt, byte label, int length,
                                    long derivationIndex) throws GeneralSecurityException {
        if (length <= 0) {
            return EMPTY;
        }
        return kdf.deriveData(
                new SrtpKdfParameterSpec(masterKey, masterSalt, label, length, derivationIndex));
    }
}
