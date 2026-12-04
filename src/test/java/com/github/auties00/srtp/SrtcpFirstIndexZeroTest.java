package com.github.auties00.srtp;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.assertEquals;

/// RFC 3711 section 3.4: "The SRTCP index MUST be set to zero before the first SRTCP packet is sent, and MUST be
/// incremented by one, modulo 2^31, after each SRTCP packet is sent", so the first SRTCP packet carries index 0.
class SrtcpFirstIndexZeroTest {
    @ParameterizedTest
    @EnumSource(SrtpCryptoSuite.class)
    @DisplayName("the first SRTCP packet a context protects carries index 0, the second index 1")
    void firstIndexIsZero(SrtpCryptoSuite suite) {
        try (var factory = new SrtpContextFactory(Packets.filled(suite.masterKeyLength(), 7),
                Packets.filled(suite.masterSaltLength(), 9), suite)) {
            var context = factory.newRtcpContext(0x11223344L);
            assertEquals(0, protectAndReadIndex(context, suite), "first packet");
            assertEquals(1, protectAndReadIndex(context, suite), "second packet");
        }
    }

    private static int protectAndReadIndex(SrtcpCryptoContext context, SrtpCryptoSuite suite) {
        var plain = Packets.rtcp(0x11223344L, Packets.filled(20, 1));
        var backing = Arrays.copyOf(plain, plain.length + context.protectionOverhead());
        var packet = new SrtpPacket(backing, 0, plain.length);
        assertEquals(SrtpErrorStatus.OK, context.protect(packet));
        var bytes = packet.toByteArray();
        // AES-GCM puts the index word last (RFC 7714 section 9.1), the RFC 3711 transforms before the tag
        var wordOffset = suite.policy().isAead() ? bytes.length - 4
                : bytes.length - 4 - suite.srtcpPolicy().authenticationTagLength();
        var word = ((bytes[wordOffset] & 0xFF) << 24) | ((bytes[wordOffset + 1] & 0xFF) << 16)
                | ((bytes[wordOffset + 2] & 0xFF) << 8) | (bytes[wordOffset + 3] & 0xFF);
        return word & 0x7FFFFFFF;
    }
}
