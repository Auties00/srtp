/**
 * A modern, dependency-free, pure-Java implementation of SRTP and SRTCP.
 *
 * <p>The module exposes a single public package, {@link com.github.auties00.srtp}. Everything under
 * {@code com.github.auties00.srtp.internal} is an implementation detail and is deliberately not exported.
 *
 * <p>All cryptography is provided by the platform ({@code java.base}): AES in counter and Galois/Counter
 * mode, HMAC-SHA1, and the standard Key Derivation Function API. There is no native code and there are no
 * third-party runtime dependencies.
 */
module com.github.auties00.srtp {
    exports com.github.auties00.srtp;

    // The SRTP key-derivation function is exposed through the standard javax.crypto.KDF API by way of a
    // small internal JCA provider. Opening the package to java.base lets the framework reflectively
    // instantiate the SPI; nothing is exported, so the provider stays invisible to callers.
    opens com.github.auties00.srtp.internal.kdf to java.base;
}
