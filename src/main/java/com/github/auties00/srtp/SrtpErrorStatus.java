package com.github.auties00.srtp;

/**
 * The outcome of a packet transformation.
 *
 * <p>Packet-level failures such as a bad authentication tag or a replayed packet are expected events on a
 * real network: a receiver under packet loss, reordering or attack will see them routinely. They are
 * therefore reported as return values rather than exceptions, so that the hot path never pays the cost of
 * building a stack trace. A caller should drop any packet whose transformation does not return {@link #OK}.
 */
public enum SrtpErrorStatus {
    /** The packet was transformed successfully. */
    OK,

    /** The packet was too short or otherwise malformed to be a valid (S)RTP/(S)RTCP packet. */
    INVALID_PACKET,

    /** The authentication tag did not match; the packet has been tampered with or corrupted. */
    AUTH_FAIL,

    /** The packet is a duplicate of one that was already received. */
    REPLAY_FAIL,

    /** The packet is older than the replay window and can no longer be checked for duplication. */
    REPLAY_OLD,

    /** A cryptographic primitive failed unexpectedly. */
    FAIL,

    /**
     * The keys are exhausted: protecting the packet would reuse a packet index, because the 48-bit SRTP index or
     * the 31-bit SRTCP index has reached its last value; or, for an incoming packet from a source a bounded
     * {@link SrtpTransformer} has never seen, admitting it would forget the replay state of a source it evicted. The
     * session must be re-keyed (RFC 3711 section 9.2).
     *
     * @since 1.0.1
     */
    KEY_EXPIRED
}
