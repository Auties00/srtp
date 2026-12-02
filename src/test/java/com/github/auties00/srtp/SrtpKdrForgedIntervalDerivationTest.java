package com.github.auties00.srtp;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * With a small key-derivation rate (SDES {@code KDR=1}, a rate of 2), an off-path sender cycling forged packets
 * through the sequence numbers ahead of the stream must not make the receiver derive session keys for each of them,
 * and a genuine stream that then jumps far ahead must still get through.
 */
class SrtpKdrForgedIntervalDerivationTest {
    private static final long SSRC = 0x01020304L;
    private static final int FORGED = 2000;

    private static SrtpContextFactory factory(SrtpCryptoSuite suite) {
        return new SrtpContextFactory(Packets.filled(suite.masterKeyLength(), 7),
                Packets.filled(suite.masterSaltLength(), 9), suite.policy(), suite.policy(), 2);
    }

    private static byte[] protect(SrtpCryptoContext sender, int sequence) {
        var plain = Packets.rtp(SSRC, sequence, Packets.filled(40, sequence));
        var packet = new SrtpPacket(Arrays.copyOf(plain, plain.length + sender.protectionOverhead()), 0, plain.length);
        assertEquals(SrtpErrorStatus.OK, sender.protect(packet));
        return packet.toByteArray();
    }

    @ParameterizedTest
    @EnumSource(value = SrtpCryptoSuite.class, names = {"AES_CM_128_HMAC_SHA1_80", "AEAD_AES_128_GCM"})
    @DisplayName("forged packets in far uncached intervals cost a bounded number of key derivations")
    void forgedFarIntervals(SrtpCryptoSuite suite) {
        try (var senderFactory = factory(suite); var receiverFactory = factory(suite)) {
            var sender = senderFactory.newRtpContext(SSRC);
            var receiver = receiverFactory.newRtpContext(SSRC);
            assertEquals(SrtpErrorStatus.OK, receiver.unprotect(new SrtpPacket(protect(sender, 100))));
            var before = receiver.derivations;
            for (var i = 0; i < FORGED; i++) {
                // ahead of the stream, each in another interval of two packets
                var sequence = 100 + 4 + 2 * (i * 7 % 16000);
                var packet = Packets.rtp(SSRC, sequence, Packets.filled(40 + 16, i));
                assertEquals(SrtpErrorStatus.AUTH_FAIL, receiver.unprotect(new SrtpPacket(packet)));
            }
            var derived = receiver.derivations - before;
            var bound = BaseSrtpCryptoContext.FAR_DERIVATION_BUDGET
                    + FORGED / BaseSrtpCryptoContext.FAR_DERIVATION_REFILL + 2;
            assertTrue(derived <= bound, derived + " session-key derivations for " + FORGED + " forged packets");

            // the sender skips far ahead, as after a long loss: its packets get through once a credit is earned
            for (var sequence = 101; sequence < 20000; sequence++) {
                protect(sender, sequence);
            }
            var refused = 0;
            for (var sequence = 20000; ; sequence++) {
                var status = receiver.unprotect(new SrtpPacket(protect(sender, sequence)));
                if (status == SrtpErrorStatus.OK) {
                    break;
                }
                assertEquals(SrtpErrorStatus.AUTH_FAIL, status);
                refused++;
                assertTrue(refused <= BaseSrtpCryptoContext.FAR_DERIVATION_REFILL, refused + " genuine packets refused");
            }
            assertEquals(SrtpErrorStatus.OK, receiver.unprotect(new SrtpPacket(protect(sender, 20000 + refused + 1))));
        }
    }
}
