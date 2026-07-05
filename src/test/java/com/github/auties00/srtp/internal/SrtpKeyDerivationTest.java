package com.github.auties00.srtp.internal;

import com.github.auties00.srtp.SrtpCryptoSuite;
import org.junit.jupiter.api.Test;

import java.util.HexFormat;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

/**
 * Verifies the SRTP key-derivation function against the published vectors of RFC 3711 (128-bit master key)
 * and RFC 6188 (256-bit master key).
 */
class SrtpKeyDerivationTest {
    private static final HexFormat HEX = HexFormat.of();

    @Test
    void deriveRtpKeysWithA128BitMasterKey() {
        var masterKey = HEX.parseHex("E1F97A0D3E018BE0D64FA32C06DE4139");
        var masterSalt = HEX.parseHex("0EC675AD498AFEEBB6960B3AABE6");
        var policy = SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80.policy();

        var keys = SrtpKeyDerivation.deriveRtp(masterKey, masterSalt, policy);

        assertArrayEquals(HEX.parseHex("C61E7A93744F39EE10734AFE3FF7A087"), keys.encryptionKey());
        assertArrayEquals(HEX.parseHex("CEBE321F6FF7716B6FD4AB49AF256A156D38BAA4"), keys.authenticationKey());
        assertArrayEquals(HEX.parseHex("30CBBC08863D8C85D49DB34A9AE1"), keys.salt());
    }

    @Test
    void deriveRtpKeysWithA256BitMasterKey() {
        var masterKey = HEX.parseHex("f0f04914b513f2763a1b1fa130f10e2998f6f6e43e4309d1e622a0e332b9f1b6");
        var masterSalt = HEX.parseHex("3b04803de51ee7c96423ab5b78d2");
        var policy = SrtpCryptoSuite.AES_256_CM_HMAC_SHA1_80.policy();

        var keys = SrtpKeyDerivation.deriveRtp(masterKey, masterSalt, policy);

        assertArrayEquals(HEX.parseHex("5ba1064e30ec51613cad926c5a28ef731ec7fb397f70a960653caf06554cd8c4"),
                keys.encryptionKey());
        assertArrayEquals(HEX.parseHex("fd9c32d39ed5fbb5a9dc96b30818454d1313dc05"), keys.authenticationKey());
        assertArrayEquals(HEX.parseHex("fa31791685ca444a9e07c6c64e93"), keys.salt());
    }

    @Test
    void aNonZeroDerivationIndexChangesTheKeys() {
        var masterKey = HEX.parseHex("E1F97A0D3E018BE0D64FA32C06DE4139");
        var masterSalt = HEX.parseHex("0EC675AD498AFEEBB6960B3AABE6");
        var policy = SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80.policy();

        var interval0 = SrtpKeyDerivation.deriveRtp(masterKey, masterSalt, policy, 0);
        var interval1 = SrtpKeyDerivation.deriveRtp(masterKey, masterSalt, policy, 1);

        // interval 0 still matches the RFC 3711 vector; interval 1 must differ
        assertArrayEquals(HEX.parseHex("C61E7A93744F39EE10734AFE3FF7A087"), interval0.encryptionKey());
        assertFalse(java.util.Arrays.equals(interval0.encryptionKey(), interval1.encryptionKey()));
    }
}
