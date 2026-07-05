package com.github.auties00.srtp.internal;

import java.util.Arrays;

/**
 * The three session keys derived from a master key and salt for one direction of one protocol: the
 * encryption key, the authentication key, and the salt used to build initialization vectors. A key that a
 * policy does not use (for example the authentication key under AES-GCM) is held as an empty array.
 *
 * @param encryptionKey     the session encryption key
 * @param authenticationKey the session authentication key
 * @param salt              the session salt
 */
public record SessionKeys(byte[] encryptionKey, byte[] authenticationKey, byte[] salt) {
    /** Overwrites all three keys with zeros. */
    public void destroy() {
        Arrays.fill(encryptionKey, (byte) 0);
        Arrays.fill(authenticationKey, (byte) 0);
        Arrays.fill(salt, (byte) 0);
    }
}
