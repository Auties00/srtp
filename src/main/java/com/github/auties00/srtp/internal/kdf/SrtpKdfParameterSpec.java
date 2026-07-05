package com.github.auties00.srtp.internal.kdf;

import java.security.spec.AlgorithmParameterSpec;

/**
 * The derivation-time inputs to the SRTP key-derivation function: the master key and salt, the label that
 * selects which session key is being produced, the number of output bytes wanted, and the derivation index
 * {@code r = packet-index DIV key-derivation-rate}, which is {@code 0} unless a non-zero key-derivation rate
 * is in effect.
 *
 * @param masterKey       the SRTP master key
 * @param masterSalt      the SRTP master salt
 * @param label           the RFC 3711 key-derivation label (0 to 5)
 * @param length          the number of key bytes to derive
 * @param derivationIndex the value {@code r} of RFC 3711 section 4.3.1, folded into the key identifier
 */
public record SrtpKdfParameterSpec(byte[] masterKey, byte[] masterSalt, int label, int length,
                                   long derivationIndex) implements AlgorithmParameterSpec {

    /** Creates a spec with a zero derivation index, the case when the key-derivation rate is zero. */
    public SrtpKdfParameterSpec(byte[] masterKey, byte[] masterSalt, int label, int length) {
        this(masterKey, masterSalt, label, length, 0);
    }
}
