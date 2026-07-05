package com.github.auties00.srtp.internal;

import org.junit.jupiter.api.Test;

import java.util.HexFormat;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;

/**
 * Verifies the AES-f8 keystream against the published RFC 3711 test vector.
 */
class F8CipherTest {
    private static final HexFormat HEX = HexFormat.of();

    @Test
    void matchesRfc3711Vector() {
        var key = HEX.parseHex("234829008467be186c3de14aae72d62c");
        var salt = HEX.parseHex("32f2870d");
        var iv = HEX.parseHex("006e5cba50681de55c621599d462564a");
        var plaintext = HEX.parseHex(
                "70736575646f72616e646f6d6e65737320697320746865206e6578742062657374207468696e67");
        var ciphertext = HEX.parseHex(
                "019ce7a26e7854014a6366aa95d4eefd1ad4172a14f9faf455b7f1d4b62bd08f562c0eef7c4802");

        var cipher = new F8Cipher(key, salt);

        var buffer = plaintext.clone();
        cipher.process(iv, buffer, 0, buffer.length);
        assertArrayEquals(ciphertext, buffer);

        cipher.process(iv, buffer, 0, buffer.length);   // f8 is symmetric: re-processing decrypts
        assertArrayEquals(plaintext, buffer);
    }
}
