package com.github.auties00.srtp;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import java.util.Arrays;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * Closing a transformer wipes the keys of the contexts it created, so it must refuse every later transform rather
 * than protect or authenticate under wiped, all-zero keys.
 */
class SrtpTransformerCloseTest {
    private static final long SSRC = 0x01020304L;

    static Stream<Arguments> policies() {
        var f8 = new SrtpPolicy(SrtpPolicy.Encryption.AES_F8, 16, SrtpPolicy.Authentication.HMAC_SHA1, 20, 10, 14);
        return Stream.of(
                Arguments.of(SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80.policy(), 0L),
                Arguments.of(SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80.policy(), 4L),
                Arguments.of(SrtpCryptoSuite.AEAD_AES_128_GCM.policy(), 0L),
                Arguments.of(SrtpCryptoSuite.NULL_HMAC_SHA1_80.policy(), 0L),
                Arguments.of(f8, 0L));
    }

    @ParameterizedTest
    @MethodSource("policies")
    void closedTransformerRefusesTransforms(SrtpPolicy policy, long rate) {
        var key = Packets.filled(policy.encryptionKeyLength() == 0 ? 16 : policy.encryptionKeyLength(), 0x11);
        var salt = Packets.filled(policy.saltLength() == 0 ? 14 : policy.saltLength(), 0x22);
        var sender = new SrtpTransformer(new SrtpContextFactory(key, salt, policy, policy, rate));
        var receiver = new SrtpTransformer(new SrtpContextFactory(key, salt, policy, policy, rate));
        var rtp = protect(sender, Packets.rtp(SSRC, 1, Packets.filled(24, 1)), false);
        var rtcp = protect(sender, Packets.rtcp(SSRC, Packets.filled(28, 2)), true);
        assertEquals(SrtpErrorStatus.OK, receiver.unprotectRtp(new SrtpPacket(rtp.clone())));
        assertEquals(SrtpErrorStatus.OK, receiver.unprotectRtcp(new SrtpPacket(rtcp.clone())));

        sender.close();
        receiver.close();
        receiver.close();

        var next = Packets.rtp(SSRC, 2, Packets.filled(24, 3));
        var backing = Arrays.copyOf(next, next.length + 32);
        assertThrows(IllegalStateException.class, () -> sender.protectRtp(new SrtpPacket(backing, 0, next.length)));
        assertThrows(IllegalStateException.class, () -> sender.protectRtcp(new SrtpPacket(backing, 0, next.length)));
        assertThrows(IllegalStateException.class, () -> receiver.unprotectRtp(new SrtpPacket(rtp.clone())));
        assertThrows(IllegalStateException.class, () -> receiver.unprotectRtcp(new SrtpPacket(rtcp.clone())));
    }

    private static byte[] protect(SrtpTransformer transformer, byte[] packet, boolean rtcp) {
        var backing = Arrays.copyOf(packet, packet.length + 32);
        var srtp = new SrtpPacket(backing, 0, packet.length);
        assertEquals(SrtpErrorStatus.OK, rtcp ? transformer.protectRtcp(srtp) : transformer.protectRtp(srtp));
        return srtp.toByteArray();
    }
}
