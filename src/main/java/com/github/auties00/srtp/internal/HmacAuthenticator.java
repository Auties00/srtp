package com.github.auties00.srtp.internal;

import com.github.auties00.srtp.SrtpException;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.security.GeneralSecurityException;

/**
 * HMAC-SHA1, the message-authentication transform of RFC 3711, truncated to the tag length of the policy.
 *
 * <p>A single instance is reused across packets: it is keyed once at construction, and each call computes a
 * tag and resets. Instances are not thread-safe.
 */
public final class HmacAuthenticator {
    private static final int FULL_TAG_LENGTH = 20;

    private final Mac mac;
    private final int tagLength;
    private final byte[] scratch = new byte[FULL_TAG_LENGTH];

    public HmacAuthenticator(byte[] keyBytes, int tagLength) {
        if (tagLength > FULL_TAG_LENGTH) {
            throw new SrtpException("HMAC-SHA1 tag length cannot exceed " + FULL_TAG_LENGTH + " bytes");
        }
        try {
            this.mac = Mac.getInstance("HmacSHA1");
            this.mac.init(new SecretKeySpec(keyBytes, "HmacSHA1"));
        } catch (GeneralSecurityException e) {
            throw new SrtpException("HmacSHA1 is not available", e);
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
            mac.update(buffer, offset, length);
            if (rollover != null) {
                mac.update(rollover, 0, 4);
            }
            mac.doFinal(scratch, 0);
        } catch (GeneralSecurityException e) {
            throw new SrtpException("HMAC-SHA1 computation failed", e);
        }
        System.arraycopy(scratch, 0, output, outputOffset, tagLength);
    }
}
