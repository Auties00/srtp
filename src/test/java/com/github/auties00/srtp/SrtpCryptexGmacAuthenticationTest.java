package com.github.auties00.srtp;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.HexFormat;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;

/// Cryptex under AES-CTR encryption with AES-GCM (GMAC) authentication: a packet carrying a header extension goes
/// through the cryptex path, which must append and check the policy's 16-byte GMAC tag like the plain SRTP path.
@DisplayName("Cryptex under AES-CTR with GMAC authentication")
class SrtpCryptexGmacAuthenticationTest {
    private static final long SSRC = 0xCAFEBABEL;
    private static final byte[] RTP_WITH_EXTENSION =
            HexFormat.of().parseHex("900f1235decafbadcafebabebede000151000200abababababababababababababababab");

    private static SrtpPolicy policy() {
        return new SrtpPolicy(SrtpPolicy.Encryption.AES_CTR, 16, SrtpPolicy.Authentication.AES_GCM, 0, 16, 14)
                .withCryptex(true);
    }

    @Test
    @DisplayName("protect appends the 16-byte GMAC tag")
    void tagged() {
        try (var factory = new SrtpContextFactory(new byte[16], new byte[14], policy(), policy())) {
            var context = factory.newRtpContext(SSRC);
            var packet = new SrtpPacket(Arrays.copyOf(RTP_WITH_EXTENSION, RTP_WITH_EXTENSION.length + 64), 0,
                    RTP_WITH_EXTENSION.length);
            assertEquals(SrtpErrorStatus.OK, context.protect(packet));
            assertEquals(RTP_WITH_EXTENSION.length + 16, packet.length());
        }
    }

    @Test
    @DisplayName("unprotect restores the original packet")
    void roundTrip() {
        try (var factory = new SrtpContextFactory(new byte[16], new byte[14], policy(), policy())) {
            var sender = factory.newRtpContext(SSRC);
            var packet = new SrtpPacket(Arrays.copyOf(RTP_WITH_EXTENSION, RTP_WITH_EXTENSION.length + 64), 0,
                    RTP_WITH_EXTENSION.length);
            assertEquals(SrtpErrorStatus.OK, sender.protect(packet));
            var received = new SrtpPacket(packet.toByteArray());
            assertEquals(SrtpErrorStatus.OK, factory.newRtpContext(SSRC).unprotect(received));
            assertArrayEquals(RTP_WITH_EXTENSION, received.toByteArray());
        }
    }

    @Test
    @DisplayName("unprotect refuses a packet whose payload was tampered with")
    void tamperedRefused() {
        try (var factory = new SrtpContextFactory(new byte[16], new byte[14], policy(), policy())) {
            var sender = factory.newRtpContext(SSRC);
            var packet = new SrtpPacket(Arrays.copyOf(RTP_WITH_EXTENSION, RTP_WITH_EXTENSION.length + 64), 0,
                    RTP_WITH_EXTENSION.length);
            assertEquals(SrtpErrorStatus.OK, sender.protect(packet));
            var wire = packet.toByteArray();
            wire[RTP_WITH_EXTENSION.length - 1] ^= 1;
            var receiver = factory.newRtpContext(SSRC);
            assertEquals(SrtpErrorStatus.AUTH_FAIL, receiver.unprotect(new SrtpPacket(wire)));
        }
    }
}
