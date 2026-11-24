package com.github.auties00.srtp;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Checks that a bounded transformer keeps the replay state of the sources it evicts for as long as it lives (RFC 3711
 * section 3.3.2): a packet recorded before the eviction is still refused, a resumed source keeps its rollover
 * counter, and a transformer that can keep no more state refuses new sources instead of forgetting.
 */
class SrtpTransformerRetiredSourcesTest {
    private static final int BOUND = 4;

    private static SrtpTransformer transformer(SrtpCryptoSuite suite, int maxSources) {
        var key = Packets.filled(suite.masterKeyLength(), 1);
        var salt = Packets.filled(suite.masterSaltLength(), 2);
        return new SrtpTransformer(new SrtpContextFactory(key, salt, suite), maxSources);
    }

    private static byte[] protectRtp(SrtpTransformer sender, long ssrc, int sequence) {
        var plain = Packets.rtp(ssrc, sequence, Packets.filled(40, sequence));
        var packet = new SrtpPacket(Arrays.copyOf(plain, plain.length + 16), 0, plain.length);
        assertEquals(SrtpErrorStatus.OK, sender.protectRtp(packet));
        return packet.toByteArray();
    }

    private static byte[] protectRtcp(SrtpTransformer sender, long ssrc) {
        var plain = Packets.rtcp(ssrc, Packets.filled(20, 7));
        var packet = new SrtpPacket(Arrays.copyOf(plain, plain.length + 24), 0, plain.length);
        assertEquals(SrtpErrorStatus.OK, sender.protectRtcp(packet));
        return packet.toByteArray();
    }

    /** Authenticates one packet each of `count` other sources, enough to evict every idle source of a full table. */
    private static void churnRtp(SrtpTransformer sender, SrtpTransformer receiver, long firstSsrc, int count) {
        for (var ssrc = firstSsrc; ssrc < firstSsrc + count; ssrc++) {
            assertEquals(SrtpErrorStatus.OK, receiver.unprotectRtp(new SrtpPacket(protectRtp(sender, ssrc, 1))));
        }
    }

    @ParameterizedTest
    @EnumSource(value = SrtpCryptoSuite.class, names = {"AES_CM_128_HMAC_SHA1_80", "AEAD_AES_128_GCM"})
    @DisplayName("an SRTP packet recorded before its source was evicted is refused as a replay after the eviction")
    void rtpReplayAfterEviction(SrtpCryptoSuite suite) {
        try (var sender = transformer(suite, Integer.MAX_VALUE); var receiver = transformer(suite, BOUND)) {
            byte[] recorded = null;
            for (var sequence = 1; sequence <= 3; sequence++) {
                var packet = protectRtp(sender, 1, sequence);
                if (sequence == 2) {
                    recorded = packet.clone();
                }
                assertEquals(SrtpErrorStatus.OK, receiver.unprotectRtp(new SrtpPacket(packet)));
            }
            churnRtp(sender, receiver, 100, 4 * BOUND);
            assertTrue(receiver.sourceCount() <= BOUND);
            assertEquals(SrtpErrorStatus.REPLAY_FAIL, receiver.unprotectRtp(new SrtpPacket(recorded.clone())));
            // the source itself resumes where it stopped
            var next = new SrtpPacket(protectRtp(sender, 1, 4));
            assertEquals(SrtpErrorStatus.OK, receiver.unprotectRtp(next));
            assertArrayEquals(Packets.rtp(1, 4, Packets.filled(40, 4)), next.toByteArray());
            assertEquals(SrtpErrorStatus.REPLAY_FAIL, receiver.unprotectRtp(new SrtpPacket(recorded)));
        }
    }

    @ParameterizedTest
    @EnumSource(value = SrtpCryptoSuite.class, names = {"AES_CM_128_HMAC_SHA1_80", "AEAD_AES_128_GCM"})
    @DisplayName("an SRTCP packet recorded before its source was evicted is refused as a replay after the eviction")
    void rtcpReplayAfterEviction(SrtpCryptoSuite suite) {
        try (var sender = transformer(suite, Integer.MAX_VALUE); var receiver = transformer(suite, BOUND)) {
            var recorded = protectRtcp(sender, 1);
            assertEquals(SrtpErrorStatus.OK, receiver.unprotectRtcp(new SrtpPacket(recorded.clone())));
            assertEquals(SrtpErrorStatus.OK, receiver.unprotectRtcp(new SrtpPacket(protectRtcp(sender, 1))));
            for (var ssrc = 100L; ssrc < 100 + 4 * BOUND; ssrc++) {
                assertEquals(SrtpErrorStatus.OK, receiver.unprotectRtcp(new SrtpPacket(protectRtcp(sender, ssrc))));
            }
            assertEquals(SrtpErrorStatus.REPLAY_FAIL, receiver.unprotectRtcp(new SrtpPacket(recorded)));
            assertEquals(SrtpErrorStatus.OK, receiver.unprotectRtcp(new SrtpPacket(protectRtcp(sender, 1))));
        }
    }

    @Test
    @DisplayName("a source evicted after its sequence number wrapped resumes with its rollover counter")
    void rolloverKept() {
        var suite = SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80;
        try (var sender = transformer(suite, Integer.MAX_VALUE); var receiver = transformer(suite, BOUND)) {
            for (var sequence : new int[]{65_534, 65_535, 0, 1}) {
                assertEquals(SrtpErrorStatus.OK, receiver.unprotectRtp(new SrtpPacket(protectRtp(sender, 1, sequence))));
            }
            churnRtp(sender, receiver, 100, 4 * BOUND);
            // a fresh context would guess rollover counter zero, and the packet would fail authentication
            assertEquals(SrtpErrorStatus.OK, receiver.unprotectRtp(new SrtpPacket(protectRtp(sender, 1, 2))));
        }
    }

    @Test
    @DisplayName("once it can keep no more evicted sources, a full transformer refuses new sources and still resumes kept ones")
    void refusesBeyondRetiredCapacity() {
        var suite = SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80;
        var bound = 1;
        var retiredCapacity = bound * SrtpTransformer.RETIRED_PER_SOURCE;
        try (var sender = transformer(suite, Integer.MAX_VALUE); var receiver = transformer(suite, bound)) {
            var recorded = protectRtp(sender, 1, 1);
            assertEquals(SrtpErrorStatus.OK, receiver.unprotectRtp(new SrtpPacket(recorded.clone())));
            // 1 live and retiredCapacity kept sources
            churnRtp(sender, receiver, 2, retiredCapacity);
            assertEquals(SrtpErrorStatus.KEY_EXPIRED,
                    receiver.unprotectRtp(new SrtpPacket(protectRtp(sender, 10_000, 1))));
            assertEquals(SrtpErrorStatus.REPLAY_FAIL, receiver.unprotectRtp(new SrtpPacket(recorded)));
            assertEquals(SrtpErrorStatus.OK, receiver.unprotectRtp(new SrtpPacket(protectRtp(sender, 1, 2))));
            assertEquals(bound, receiver.sourceCount());
            // forgetting a source makes room for one new source
            assertTrue(receiver.removeSource(5));
            assertEquals(SrtpErrorStatus.OK, receiver.unprotectRtp(new SrtpPacket(protectRtp(sender, 10_000, 2))));
            assertEquals(SrtpErrorStatus.KEY_EXPIRED,
                    receiver.unprotectRtp(new SrtpPacket(protectRtp(sender, 10_001, 1))));
        }
    }
}
