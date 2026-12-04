package com.github.auties00.srtp;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.assertEquals;

/// An SRTCP packet whose index word sets the encryption flag carries an encrypted payload (RFC 3711 section 3.4). A
/// receiver whose policy has no encryption, and so no key to decrypt it, cannot turn it back into RTCP: the AES-GCM
/// and GMAC path refuses such a packet as `INVALID_PACKET` ("the flag claims an encryption this policy has no key
/// for"), and the HMAC-SHA1 path must not instead report `OK` and hand the ciphertext out as the RTCP payload.
class SrtcpEncryptedFlagWithoutCipherTest {
    private static final long SSRC = 0x0BADCAFEL;

    @Test
    @DisplayName("an HMAC-SHA1 receiver without encryption refuses an SRTCP packet flagged as encrypted")
    void hmacRefusesEncryptedFlag() {
        var key = Packets.filled(16, 0x21);
        var salt = Packets.filled(14, 0x22);
        // both suites derive the same SRTCP authentication key, label 4, from the same master key and salt
        try (var encrypting = new SrtpContextFactory(key, salt, SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80);
             var plain = new SrtpContextFactory(key, salt, SrtpCryptoSuite.NULL_HMAC_SHA1_80)) {
            var rtcp = Packets.rtcp(SSRC, Packets.filled(24, 0x33));
            var packet = new SrtpPacket(Arrays.copyOf(rtcp, rtcp.length + 64), 0, rtcp.length);
            assertEquals(SrtpErrorStatus.OK, encrypting.newRtcpContext(SSRC).protect(packet));
            var received = new SrtpPacket(packet.toByteArray());
            var status = plain.newRtcpContext(SSRC).unprotect(received);
            assertEquals(SrtpErrorStatus.INVALID_PACKET, status,
                    "returned " + status + " with payload " + Arrays.toString(received.toByteArray())
                            + " for the RTCP " + Arrays.toString(rtcp));
        }
    }
}
