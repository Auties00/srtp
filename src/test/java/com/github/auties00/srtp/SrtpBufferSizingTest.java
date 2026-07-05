package com.github.auties00.srtp;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * Verifies that the protection overhead is precomputable and that a buffer sized with it up front is
 * transformed entirely in place, without the backing array being reallocated.
 */
class SrtpBufferSizingTest {
    private static final long SSRC = 0x0BADF00DL;

    @ParameterizedTest
    @EnumSource(SrtpCryptoSuite.class)
    void rtpProtectStaysInPlaceWhenPreSized(SrtpCryptoSuite suite) {
        var masterKey = Packets.filled(suite.masterKeyLength(), 0x11);
        var masterSalt = Packets.filled(suite.masterSaltLength(), 0x22);
        try (var factory = new SrtpContextFactory(masterKey, masterSalt, suite)) {
            var context = factory.newRtpContext(SSRC);
            var overhead = context.protectionOverhead();
            assertEquals(factory.rtpProtectionOverhead(), overhead);

            var rtp = Packets.rtp(SSRC, 5000, Packets.filled(40, 0x33));
            var backing = Arrays.copyOf(rtp, rtp.length + overhead);
            var packet = new SrtpPacket(backing, 0, rtp.length);

            assertEquals(SrtpErrorStatus.OK, context.protect(packet));
            assertSame(backing, packet.buffer(), "a correctly sized buffer must not be reallocated");
            assertEquals(rtp.length + overhead, packet.length());
        }
    }

    @ParameterizedTest
    @EnumSource(SrtpCryptoSuite.class)
    void rtcpProtectStaysInPlaceWhenPreSized(SrtpCryptoSuite suite) {
        var masterKey = Packets.filled(suite.masterKeyLength(), 0x44);
        var masterSalt = Packets.filled(suite.masterSaltLength(), 0x55);
        try (var factory = new SrtpContextFactory(masterKey, masterSalt, suite)) {
            var context = factory.newRtcpContext(SSRC);
            var overhead = context.protectionOverhead();
            assertEquals(factory.rtcpProtectionOverhead(), overhead);

            var rtcp = Packets.rtcp(SSRC, Packets.filled(40, 0x66));
            var backing = Arrays.copyOf(rtcp, rtcp.length + overhead);
            var packet = new SrtpPacket(backing, 0, rtcp.length);

            assertEquals(SrtpErrorStatus.OK, context.protect(packet));
            assertSame(backing, packet.buffer(), "a correctly sized buffer must not be reallocated");
            assertEquals(rtcp.length + overhead, packet.length());
        }
    }

    @Test
    void protectRejectsAnUndersizedBuffer() {
        var suite = SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80;
        var masterKey = Packets.filled(suite.masterKeyLength(), 0x11);
        var masterSalt = Packets.filled(suite.masterSaltLength(), 0x22);
        try (var factory = new SrtpContextFactory(masterKey, masterSalt, suite)) {
            var context = factory.newRtpContext(SSRC);
            // a buffer sized to the packet exactly, with no room for the tag
            var packet = new SrtpPacket(Packets.rtp(SSRC, 5000, Packets.filled(40, 0x33)));
            assertThrows(IllegalArgumentException.class, () -> context.protect(packet));
        }
    }
}
