/**
 * A modern, dependency-free, pure-Java implementation of SRTP and SRTCP.
 *
 * <p>The module exposes a single public package, {@link com.github.auties00.srtp}. Everything under
 * {@code com.github.auties00.srtp.internal} is an implementation detail and is deliberately not exported.
 *
 * <p>All cryptography is provided by the platform ({@code java.base}): AES in counter and Galois/Counter
 * mode, and HMAC-SHA1. There is no native code and there are no third-party runtime dependencies.
 */
module com.github.auties00.srtp {
    exports com.github.auties00.srtp;
}
