package com.github.auties00.srtp;

import java.util.Objects;

/**
 * The set of algorithms and parameters that govern how a stream is protected.
 *
 * <p>A policy is an immutable value. It is normally obtained from a {@link SrtpCryptoSuite} through
 * {@link SrtpCryptoSuite#policy()}, but it can also be constructed directly to describe a non-standard
 * combination. All lengths are expressed in <em>bytes</em>.
 *
 * @param encryption               the encryption transform
 * @param encryptionKeyLength      the length of the session encryption key, in bytes
 * @param authentication           the message-authentication transform; must be {@link Authentication#NULL} when the
 *                                 encryption transform is itself authenticated (AES-GCM)
 * @param authenticationKeyLength  the length of the session authentication key, in bytes
 * @param authenticationTagLength  the length of the authentication tag appended to every packet, in bytes;
 *                                 for AES-GCM this is the length of the built-in AEAD tag
 * @param saltLength               the length of the session salt, in bytes
 * @param sendReplayProtection     whether outbound indices are checked for consistency
 * @param receiveReplayProtection  whether inbound packets are checked against the replay window
 * @param cryptex                  whether RTP header extensions and CSRCs are encrypted (RFC 9335);
 *                                 applies to RTP only and requires AES-CTR or AES-GCM encryption
 * @param replayWindowSize         the number of packets, the newest included, the replay window tracks per stream,
 *                                 from {@value #MIN_REPLAY_WINDOW_SIZE} to {@value #MAX_REPLAY_WINDOW_SIZE}: a packet
 *                                 this many or more indices behind the newest one is rejected as too old, so a
 *                                 receiver that expects retransmissions under their original index (a NACK answered
 *                                 without RTX) sizes it to cover how far back the sender resends
 */
public record SrtpPolicy(
        Encryption encryption,
        int encryptionKeyLength,
        Authentication authentication,
        int authenticationKeyLength,
        int authenticationTagLength,
        int saltLength,
        boolean sendReplayProtection,
        boolean receiveReplayProtection,
        boolean cryptex,
        int replayWindowSize
) {
    /** The smallest replay window, and the one a policy has unless asked otherwise (RFC 3711 section 3.3.2). */
    public static final int MIN_REPLAY_WINDOW_SIZE = 64;

    /**
     * The largest replay window: half the sequence-number space, beyond which a receiver could no longer tell an old
     * packet from one after a rollover (RFC 3711 section 3.3.1).
     */
    public static final int MAX_REPLAY_WINDOW_SIZE = 1 << 15;

    /** The confidentiality transform applied to the payload. */
    public enum Encryption {
        /** No encryption; the payload is left in the clear. */
        NULL,
        /** AES in Segmented Integer Counter mode (RFC 3711). */
        AES_CTR,
        /** AES in f8 mode, the alternative stream transform of RFC 3711. */
        AES_F8,
        /** AES in Galois/Counter mode, an authenticated encryption transform (RFC 7714). */
        AES_GCM
    }

    /** The message-authentication transform applied to the packet. */
    public enum Authentication {
        /** No standalone authentication (used with AES-GCM encryption, which authenticates internally). */
        NULL,
        /** HMAC-SHA1, truncated to {@link #authenticationTagLength()} bytes (RFC 3711). */
        HMAC_SHA1,
        /**
         * AES-GCM used purely as a message-authentication code (GMAC): the whole packet is authenticated but
         * the payload is left in the clear. Combined with {@link Encryption#NULL} this gives integrity
         * without confidentiality (RFC 7714). The GMAC key is the derived session encryption key, so
         * {@link #encryptionKeyLength()} must be non-zero.
         */
        AES_GCM
    }

    /**
     * Validates that the algorithms are present and compatible, the lengths are non-negative and the replay window is
     * in range.
     */
    public SrtpPolicy {
        Objects.requireNonNull(encryption, "encryption");
        Objects.requireNonNull(authentication, "authentication");
        if (encryptionKeyLength < 0
                || authenticationKeyLength < 0
                || authenticationTagLength < 0
                || saltLength < 0) {
            throw new IllegalArgumentException("policy lengths must be non-negative");
        }
        if ((encryption == Encryption.AES_GCM || authentication == Authentication.AES_GCM)
                && authenticationTagLength != 16) {
            throw new IllegalArgumentException("AES-GCM requires a 16-byte authentication tag");
        }
        if (encryption == Encryption.AES_GCM && authentication != Authentication.NULL) {
            throw new IllegalArgumentException("AES-GCM encryption authenticates itself and takes no separate authentication");
        }
        if (cryptex && encryption != Encryption.AES_CTR && encryption != Encryption.AES_GCM) {
            throw new IllegalArgumentException("cryptex requires AES_CTR or AES_GCM encryption");
        }
        if (replayWindowSize < MIN_REPLAY_WINDOW_SIZE || replayWindowSize > MAX_REPLAY_WINDOW_SIZE) {
            throw new IllegalArgumentException("replay window size must be between " + MIN_REPLAY_WINDOW_SIZE
                    + " and " + MAX_REPLAY_WINDOW_SIZE + ": " + replayWindowSize);
        }
    }

    /**
     * Creates a policy with the smallest replay window, {@value #MIN_REPLAY_WINDOW_SIZE} packets.
     *
     * @param encryption              the encryption transform
     * @param encryptionKeyLength     the length of the session encryption key, in bytes
     * @param authentication          the message-authentication transform
     * @param authenticationKeyLength the length of the session authentication key, in bytes
     * @param authenticationTagLength the length of the authentication tag, in bytes
     * @param saltLength              the length of the session salt, in bytes
     * @param sendReplayProtection    whether outbound indices are checked for consistency
     * @param receiveReplayProtection whether inbound packets are checked against the replay window
     * @param cryptex                 whether RTP header extensions and CSRCs are encrypted (RFC 9335)
     */
    public SrtpPolicy(Encryption encryption,
                      int encryptionKeyLength,
                      Authentication authentication,
                      int authenticationKeyLength,
                      int authenticationTagLength,
                      int saltLength,
                      boolean sendReplayProtection,
                      boolean receiveReplayProtection,
                      boolean cryptex) {
        this(encryption, encryptionKeyLength, authentication, authenticationKeyLength, authenticationTagLength,
                saltLength, sendReplayProtection, receiveReplayProtection, cryptex, MIN_REPLAY_WINDOW_SIZE);
    }

    /**
     * Creates a policy with replay protection enabled in both directions, the recommended default, over a window of
     * {@value #MIN_REPLAY_WINDOW_SIZE} packets.
     *
     * @param encryption              the encryption transform
     * @param encryptionKeyLength     the length of the session encryption key, in bytes
     * @param authentication          the message-authentication transform
     * @param authenticationKeyLength the length of the session authentication key, in bytes
     * @param authenticationTagLength the length of the authentication tag, in bytes
     * @param saltLength              the length of the session salt, in bytes
     */
    public SrtpPolicy(Encryption encryption,
                      int encryptionKeyLength,
                      Authentication authentication,
                      int authenticationKeyLength,
                      int authenticationTagLength,
                      int saltLength) {
        this(encryption, encryptionKeyLength, authentication, authenticationKeyLength,
                authenticationTagLength, saltLength, true, true, false, MIN_REPLAY_WINDOW_SIZE);
    }

    /**
     * {@return a copy of this policy with the given replay-protection flags}
     *
     * @param send    whether outbound indices are checked for consistency
     * @param receive whether inbound packets are checked against the replay window
     */
    public SrtpPolicy withReplayProtection(boolean send, boolean receive) {
        return new SrtpPolicy(encryption, encryptionKeyLength, authentication, authenticationKeyLength,
                authenticationTagLength, saltLength, send, receive, cryptex, replayWindowSize);
    }

    /**
     * {@return a copy of this policy with header-extension and CSRC encryption (RFC 9335) enabled or disabled}
     *
     * @param cryptex whether to encrypt header extensions and CSRCs
     */
    public SrtpPolicy withCryptex(boolean cryptex) {
        return new SrtpPolicy(encryption, encryptionKeyLength, authentication, authenticationKeyLength,
                authenticationTagLength, saltLength, sendReplayProtection, receiveReplayProtection, cryptex,
                replayWindowSize);
    }

    /**
     * {@return a copy of this policy whose replay window tracks the given number of packets}
     *
     * @param replayWindowSize the number of packets, from {@value #MIN_REPLAY_WINDOW_SIZE} to
     *                         {@value #MAX_REPLAY_WINDOW_SIZE}
     * @throws IllegalArgumentException if the size is out of range
     * @since 1.0.1
     */
    public SrtpPolicy withReplayWindowSize(int replayWindowSize) {
        return new SrtpPolicy(encryption, encryptionKeyLength, authentication, authenticationKeyLength,
                authenticationTagLength, saltLength, sendReplayProtection, receiveReplayProtection, cryptex,
                replayWindowSize);
    }

    /** {@return whether this policy uses an authenticated-encryption transform (AES-GCM)} */
    public boolean isAead() {
        return encryption == Encryption.AES_GCM;
    }
}
