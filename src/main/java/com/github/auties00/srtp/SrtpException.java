package com.github.auties00.srtp;

/**
 * Thrown when an SRTP session cannot be set up, for example because the supplied keying material has the
 * wrong length for the chosen crypto suite, or because the platform is missing a required cryptographic
 * algorithm.
 *
 * <p>This exception signals a configuration or environment problem, not a per-packet failure. Per-packet
 * failures are reported through {@link SrtpErrorStatus}.
 */
public class SrtpException extends RuntimeException {

    /**
     * Creates an exception with the given detail message.
     *
     * @param message the detail message
     */
    public SrtpException(String message) {
        super(message);
    }

    /**
     * Creates an exception with the given detail message and cause.
     *
     * @param message the detail message
     * @param cause   the underlying cause
     */
    public SrtpException(String message, Throwable cause) {
        super(message, cause);
    }
}
