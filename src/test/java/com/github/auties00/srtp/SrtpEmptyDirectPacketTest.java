package com.github.auties00.srtp;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.nio.ByteBuffer;

import static org.junit.jupiter.api.Assertions.assertEquals;

/// An empty datagram in a direct buffer is a malformed packet like any other: the contexts report it as
/// `INVALID_PACKET`, as they do for an empty array-backed packet, instead of throwing (the README: per-packet failures
/// "are returned as an `SrtpErrorStatus`, never thrown").
class SrtpEmptyDirectPacketTest {
    private static SrtpContextFactory factory(SrtpCryptoSuite suite) {
        return new SrtpContextFactory(new byte[suite.masterKeyLength()], new byte[suite.masterSaltLength()], suite);
    }

    private static SrtpPacket emptyDirect() {
        return new SrtpPacket(ByteBuffer.allocateDirect(64).limit(0));
    }

    @ParameterizedTest
    @EnumSource(SrtpCryptoSuite.class)
    @DisplayName("an SRTP context refuses an empty direct packet as malformed")
    void rtpUnprotect(SrtpCryptoSuite suite) {
        try (var factory = factory(suite)) {
            assertEquals(SrtpErrorStatus.INVALID_PACKET, factory.newRtpContext(1).unprotect(emptyDirect()));
        }
    }

    @ParameterizedTest
    @EnumSource(SrtpCryptoSuite.class)
    @DisplayName("an SRTCP context refuses an empty direct packet as malformed")
    void rtcpUnprotect(SrtpCryptoSuite suite) {
        try (var factory = factory(suite)) {
            assertEquals(SrtpErrorStatus.INVALID_PACKET, factory.newRtcpContext(1).unprotect(emptyDirect()));
        }
    }

    @ParameterizedTest
    @EnumSource(SrtpCryptoSuite.class)
    @DisplayName("an SRTCP context refuses to protect an empty direct packet as malformed")
    void rtcpProtect(SrtpCryptoSuite suite) {
        try (var factory = factory(suite)) {
            var packet = new SrtpPacket(ByteBuffer.allocateDirect(0));
            assertEquals(SrtpErrorStatus.INVALID_PACKET, factory.newRtcpContext(1).protect(packet));
        }
    }
}
