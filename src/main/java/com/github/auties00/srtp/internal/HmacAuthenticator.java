package com.github.auties00.srtp.internal;

import com.github.auties00.srtp.SrtpException;

import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.Arrays;

/**
 * HMAC-SHA1 (RFC 2104), the message-authentication transform of RFC 3711, truncated to the tag length of the
 * policy.
 *
 * <p>A single instance is reused across packets: the padded keys are computed once at construction, and each
 * call runs the inner and the outer hash into a reusable buffer. The construction is built on two
 * {@link MessageDigest} instances rather than {@link javax.crypto.Mac} because the JDK's {@code Mac.doFinal}
 * into a caller array allocates the full tag, and its HMAC allocates the inner digest, on every packet; this
 * one allocates nothing. Instances are not thread-safe.
 */
public final class HmacAuthenticator {
    private static final int FULL_TAG_LENGTH = 20;
    private static final int BLOCK_LENGTH = 64;

    private final MessageDigest inner;
    private final MessageDigest outer;
    private final byte[] innerPad = new byte[BLOCK_LENGTH];
    private final byte[] outerPad = new byte[BLOCK_LENGTH];
    private final int tagLength;
    private final byte[] scratch = new byte[FULL_TAG_LENGTH];

    public HmacAuthenticator(byte[] keyBytes, int tagLength) {
        if (tagLength > FULL_TAG_LENGTH) {
            throw new SrtpException("HMAC-SHA1 tag length cannot exceed " + FULL_TAG_LENGTH + " bytes");
        }
        try {
            this.inner = MessageDigest.getInstance("SHA-1");
            this.outer = MessageDigest.getInstance("SHA-1");
        } catch (GeneralSecurityException e) {
            throw new SrtpException("SHA-1 is not available", e);
        }
        var key = keyBytes.length > BLOCK_LENGTH ? inner.digest(keyBytes) : keyBytes;
        for (var i = 0; i < BLOCK_LENGTH; i++) {
            var k = i < key.length ? key[i] : 0;
            innerPad[i] = (byte) (k ^ 0x36);
            outerPad[i] = (byte) (k ^ 0x5c);
        }
        if (key != keyBytes) {
            Arrays.fill(key, (byte) 0);
        }
        this.tagLength = tagLength;
    }

    /** {@return the truncated tag length in bytes} */
    public int tagLength() {
        return tagLength;
    }

    /**
     * Computes the authentication tag over a region, optionally followed by a four-byte rollover counter,
     * and writes the truncated tag into {@code output} at {@code outputOffset}.
     *
     * @param buffer         the data to authenticate
     * @param offset         the index of the first byte to authenticate
     * @param length         the number of bytes to authenticate
     * @param rollover       four bytes of rollover counter to append, or {@code null} for none (SRTCP)
     * @param output         the destination for the tag
     * @param outputOffset   the index at which to write the tag
     */
    public void computeTag(byte[] buffer, int offset, int length, byte[] rollover,
                           byte[] output, int outputOffset) {
        try {
            inner.update(innerPad, 0, BLOCK_LENGTH);
            inner.update(buffer, offset, length);
            if (rollover != null) {
                inner.update(rollover, 0, 4);
            }
            inner.digest(scratch, 0, FULL_TAG_LENGTH);
            outer.update(outerPad, 0, BLOCK_LENGTH);
            outer.update(scratch, 0, FULL_TAG_LENGTH);
            outer.digest(scratch, 0, FULL_TAG_LENGTH);
        } catch (GeneralSecurityException e) {
            throw new SrtpException("HMAC-SHA1 computation failed", e);
        }
        System.arraycopy(scratch, 0, output, outputOffset, tagLength);
    }

    /** Overwrites the padded keys and the scratch tag with zeros. */
    public void destroy() {
        Arrays.fill(innerPad, (byte) 0);
        Arrays.fill(outerPad, (byte) 0);
        Arrays.fill(scratch, (byte) 0);
    }
}
