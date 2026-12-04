package com.github.auties00.srtp.internal;

import javax.crypto.SecretKey;
import java.io.Serial;
import java.util.Arrays;

/**
 * A raw AES key that can be wiped, which {@link javax.crypto.spec.SecretKeySpec} cannot: its copy of the key
 * stays in memory for as long as the spec is reachable.
 *
 * <p>Once {@link #destroy()} has run, {@link #getEncoded()} throws, so a cipher can never be initialized with the
 * wiped, all-zero key.
 */
public final class AesKey implements SecretKey {
    @Serial
    private static final long serialVersionUID = 1L;

    private final byte[] key;
    private volatile boolean destroyed;

    /**
     * Creates a key holding a copy of {@code key}.
     *
     * @param key the raw key, 16, 24 or 32 bytes
     */
    public AesKey(byte[] key) {
        this.key = key.clone();
    }

    @Override
    public String getAlgorithm() {
        return "AES";
    }

    @Override
    public String getFormat() {
        return "RAW";
    }

    /**
     * {@return a copy of the key}
     *
     * @throws IllegalStateException if the key was destroyed
     */
    @Override
    public byte[] getEncoded() {
        if (destroyed) {
            throw new IllegalStateException("the key was destroyed");
        }
        return key.clone();
    }

    /** {@return the length of the key in bytes} */
    public int length() {
        return key.length;
    }

    /** Overwrites the key with zeros. */
    @Override
    public void destroy() {
        destroyed = true;
        Arrays.fill(key, (byte) 0);
    }

    @Override
    public boolean isDestroyed() {
        return destroyed;
    }
}
