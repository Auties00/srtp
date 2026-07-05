package com.github.auties00.srtp.internal.kdf;

import java.security.Provider;

/**
 * A minimal JCA provider that registers the SRTP key-derivation function under the algorithm name
 * {@code SRTPKDF}, so that it can be obtained with {@code KDF.getInstance("SRTPKDF", new SrtpKdfProvider())}.
 *
 * <p>The provider is used locally: an instance is passed straight to {@code KDF.getInstance} rather than
 * installed globally with {@link java.security.Security#addProvider}. That keeps the derivation entirely
 * self-contained, with no process-wide state and no ordering dependency on other providers.
 */
public final class SrtpKdfProvider extends Provider {
    /** A shared, immutable instance; the provider holds no mutable state. */
    public static final SrtpKdfProvider INSTANCE = new SrtpKdfProvider();

    public SrtpKdfProvider() {
        super("SRTP-KDF", "1.0", "SRTP key derivation (RFC 3711)");
        putService(new Service(this, "KDF", "SRTPKDF", SrtpKdfSpi.class.getName(), null, null));
    }
}
