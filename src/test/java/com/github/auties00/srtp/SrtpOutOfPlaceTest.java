package com.github.auties00.srtp;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.nio.ByteBuffer;
import java.util.Arrays;
import java.util.Random;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * Checks that protecting a packet into another one yields exactly the bytes protecting a copy in place does, for
 * every suite, cryptex and direct buffers, and leaves the source unchanged.
 */
class SrtpOutOfPlaceTest {
    private static final long SSRC = 0x55667788L;
    private static final int PACKETS = 40;

    private static void compare(SrtpPolicy policy, boolean direct) {
        var key = Packets.filled(policy.encryptionKeyLength() == 0 ? 16 : policy.encryptionKeyLength(), 0x5A);
        var salt = Packets.filled(policy.isAead() ? 12 : 14, 0x6B);
        try (var inPlaceFactory = new SrtpContextFactory(key, salt, policy, policy);
             var outOfPlaceFactory = new SrtpContextFactory(key, salt, policy, policy)) {
            var inPlace = inPlaceFactory.newRtpContext(SSRC);
            var outOfPlace = outOfPlaceFactory.newRtpContext(SSRC);
            var random = new Random(policy.hashCode());
            for (var i = 0; i < PACKETS; i++) {
                var payload = new byte[1 + random.nextInt(1200)];
                random.nextBytes(payload);
                var original = Packets.rtp(SSRC, 65_500 + i, payload);
                var copy = Arrays.copyOf(original, original.length + inPlace.protectionOverhead());
                var expected = new SrtpPacket(copy, 0, original.length);
                assertEquals(SrtpErrorStatus.OK, inPlace.protect(expected));

                var sourceBytes = original.clone();
                var source = direct
                        ? new SrtpPacket(ByteBuffer.allocateDirect(sourceBytes.length).put(sourceBytes).flip())
                        : new SrtpPacket(sourceBytes);
                var room = original.length + outOfPlace.protectionOverhead() + 7;
                var destination = direct
                        ? new SrtpPacket(ByteBuffer.allocateDirect(room).position(3).limit(3))
                        : new SrtpPacket(new byte[room], 3, 0);
                assertEquals(SrtpErrorStatus.OK, outOfPlace.protect(source, destination));
                assertArrayEquals(expected.toByteArray(), destination.toByteArray(), "packet " + i);
                assertArrayEquals(original, source.toByteArray(), "the source is unchanged");
            }
        }
    }

    @ParameterizedTest
    @EnumSource(SrtpCryptoSuite.class)
    void matchesInPlace(SrtpCryptoSuite suite) {
        compare(suite.policy(), false);
    }

    @ParameterizedTest
    @EnumSource(SrtpCryptoSuite.class)
    void matchesInPlaceDirect(SrtpCryptoSuite suite) {
        compare(suite.policy(), true);
    }

    @Test
    void matchesInPlaceCryptex() {
        compare(SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80.policy().withCryptex(true), false);
        compare(SrtpCryptoSuite.AEAD_AES_128_GCM.policy().withCryptex(true), false);
    }

    @Test
    void routesThroughTheTransformer() {
        var suite = SrtpCryptoSuite.AEAD_AES_128_GCM;
        var key = Packets.filled(suite.masterKeyLength(), 0x11);
        var salt = Packets.filled(suite.masterSaltLength(), 0x22);
        try (var sender = new SrtpTransformer(new SrtpContextFactory(key, salt, suite));
             var receiver = new SrtpTransformer(new SrtpContextFactory(key, salt, suite))) {
            var original = Packets.rtp(SSRC, 7, new byte[100]);
            var destination = new SrtpPacket(new byte[original.length + 16], 0, 0);
            assertEquals(SrtpErrorStatus.OK, sender.protectRtp(new SrtpPacket(original.clone()), destination));
            var inbound = new SrtpPacket(destination.toByteArray());
            assertEquals(SrtpErrorStatus.OK, receiver.unprotectRtp(inbound));
            assertArrayEquals(original, inbound.toByteArray());
        }
    }

    @Test
    void refusesAShortDestination() {
        var suite = SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80;
        try (var factory = new SrtpContextFactory(Packets.filled(16, 1), Packets.filled(14, 2), suite)) {
            var context = factory.newRtpContext(SSRC);
            var original = Packets.rtp(SSRC, 1, new byte[40]);
            var destination = new SrtpPacket(new byte[original.length + 9], 0, 0);
            assertThrows(IllegalArgumentException.class,
                    () -> context.protect(new SrtpPacket(original), destination));
        }
    }
}
