package com.github.auties00.srtp;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import java.util.Arrays;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;

/// A session salt shorter than the IV bytes it is copied into (14 for AES-CTR, 12 for AES-GCM) must leave the rest of
/// the IV zero for every packet, so a packet's keystream depends on its own index alone and a receiver that lost the
/// packets before it still decrypts it.
@DisplayName("A session salt shorter than the IV")
class SrtpCounterModeShortSaltTest {
    static Stream<Arguments> policies() {
        return Stream.of(
                Arguments.of(new SrtpPolicy(SrtpPolicy.Encryption.AES_CTR, 16, SrtpPolicy.Authentication.HMAC_SHA1, 20, 10, 12)),
                Arguments.of(new SrtpPolicy(SrtpPolicy.Encryption.AES_GCM, 16, SrtpPolicy.Authentication.NULL, 0, 16, 8)));
    }

    @ParameterizedTest
    @MethodSource("policies")
    @DisplayName("decrypts an RTP packet without the ones protected before it")
    void rtpIndependent(SrtpPolicy policy) {
        try (var factory = factory(policy)) {
            var sender = factory.newRtpContext(0x1234);
            byte[] second = null;
            byte[] secondPlain = null;
            for (var sequence = 1; sequence <= 2; sequence++) {
                var rtp = Packets.rtp(0x1234, sequence, Packets.filled(32, sequence));
                var packet = new SrtpPacket(Arrays.copyOf(rtp, rtp.length + 64), 0, rtp.length);
                assertEquals(SrtpErrorStatus.OK, sender.protect(packet));
                second = packet.toByteArray();
                secondPlain = rtp;
            }
            var receiver = factory.newRtpContext(0x1234);
            var received = new SrtpPacket(second);
            assertEquals(SrtpErrorStatus.OK, receiver.unprotect(received));
            assertArrayEquals(secondPlain, received.toByteArray());
        }
    }

    @ParameterizedTest
    @MethodSource("policies")
    @DisplayName("decrypts an RTCP packet without the ones protected before it")
    void rtcpIndependent(SrtpPolicy policy) {
        try (var factory = factory(policy)) {
            var sender = factory.newRtcpContext(0x1234);
            byte[] second = null;
            byte[] secondPlain = null;
            for (var round = 1; round <= 2; round++) {
                var rtcp = Packets.rtcp(0x1234, Packets.filled(32, round));
                var packet = new SrtpPacket(Arrays.copyOf(rtcp, rtcp.length + 64), 0, rtcp.length);
                assertEquals(SrtpErrorStatus.OK, sender.protect(packet));
                second = packet.toByteArray();
                secondPlain = rtcp;
            }
            var receiver = factory.newRtcpContext(0x1234);
            var received = new SrtpPacket(second);
            assertEquals(SrtpErrorStatus.OK, receiver.unprotect(received));
            assertArrayEquals(secondPlain, received.toByteArray());
        }
    }

    private static SrtpContextFactory factory(SrtpPolicy policy) {
        var key = new byte[16];
        Arrays.fill(key, (byte) 3);
        return new SrtpContextFactory(key, new byte[policy.saltLength()], policy, policy);
    }
}
