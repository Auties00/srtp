package com.github.auties00.srtp;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.ReadOnlyBufferException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Random;
import java.util.function.IntFunction;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Checks that packets held in heap and direct {@link ByteBuffer}s, at any position, transform to exactly the bytes
 * an array-backed packet does, for every suite, with and without cryptex, for RTP and RTCP, and that the buffer's
 * limit follows the packet.
 */
class SrtpByteBufferTest {
    private static final long SSRC = 0x0BADCAFEL;

    static Stream<Arguments> cases() {
        var cases = new ArrayList<Arguments>();
        for (var suite : SrtpCryptoSuite.values()) {
            for (var direct : new boolean[]{false, true}) {
                cases.add(Arguments.of(suite, false, direct));
                if (suite.policy().encryption() != SrtpPolicy.Encryption.NULL) {
                    cases.add(Arguments.of(suite, true, direct));
                }
            }
        }
        return cases.stream();
    }

    @ParameterizedTest(name = "{0} cryptex={1} direct={2}")
    @MethodSource("cases")
    @DisplayName("protects and unprotects RTP and RTCP in a buffer exactly as in an array")
    void matchesArrays(SrtpCryptoSuite suite, boolean cryptex, boolean direct) {
        IntFunction<ByteBuffer> allocator = direct ? ByteBuffer::allocateDirect : ByteBuffer::allocate;
        var key = Packets.filled(suite.masterKeyLength(), 0x31);
        var salt = Packets.filled(suite.masterSaltLength(), 0x32);
        var rtpPolicy = suite.policy().withCryptex(cryptex);
        try (var arraySide = new SrtpContextFactory(key, salt, rtpPolicy, suite.policy());
             var bufferSide = new SrtpContextFactory(key, salt, rtpPolicy, suite.policy());
             var receiver = new SrtpContextFactory(key, salt, rtpPolicy, suite.policy())) {
            var arrayTx = arraySide.newRtpContext(SSRC);
            var bufferTx = bufferSide.newRtpContext(SSRC);
            var rx = receiver.newRtpContext(SSRC);
            var arrayRtcp = arraySide.newRtcpContext(SSRC);
            var bufferRtcp = bufferSide.newRtcpContext(SSRC);
            var rtcpRx = receiver.newRtcpContext(SSRC);
            var random = new Random(suite.ordinal() * 4L + (cryptex ? 2 : 0) + (direct ? 1 : 0));
            for (var i = 0; i < 40; i++) {
                var payload = new byte[random.nextInt(300)];
                random.nextBytes(payload);
                // cryptex inserts an empty extension before CSRCs that have none, which unprotection keeps
                var csrcs = cryptex && (i & 1) == 0 ? 0 : i % 3;
                var plain = rtpWithHeader(SSRC, 7000 + i, payload, csrcs);
                var expected = protectArray(arrayTx, plain);

                var position = random.nextInt(7);
                var buffer = allocator.apply(position + plain.length + arrayTx.protectionOverhead() + random.nextInt(5));
                buffer.order(random.nextBoolean() ? ByteOrder.BIG_ENDIAN : ByteOrder.LITTLE_ENDIAN);
                buffer.position(position).put(plain).flip().position(position);
                var packet = new SrtpPacket(buffer);
                assertEquals(SrtpErrorStatus.OK, bufferTx.protect(packet));
                assertEquals(position, buffer.position());
                assertEquals(expected.length, buffer.remaining());
                assertArrayEquals(expected, packet.toByteArray());
                assertArrayEquals(expected, packet.toMemorySegment().toArray(java.lang.foreign.ValueLayout.JAVA_BYTE));

                var inbound = new SrtpPacket(buffer);
                assertEquals(SrtpErrorStatus.OK, rx.unprotect(inbound));
                assertArrayEquals(plain, inbound.toByteArray());
                assertEquals(plain.length, buffer.remaining());

                var rtcp = Packets.rtcp(SSRC, Arrays.copyOf(payload, payload.length & ~3));
                var expectedRtcp = protectArray(arrayRtcp, rtcp);
                var rtcpBuffer = allocator.apply(rtcp.length + arrayRtcp.protectionOverhead());
                rtcpBuffer.put(rtcp).flip();
                assertEquals(SrtpErrorStatus.OK, bufferRtcp.protect(new SrtpPacket(rtcpBuffer)));
                assertArrayEquals(expectedRtcp, new SrtpPacket(rtcpBuffer.duplicate()).toByteArray());
                assertEquals(SrtpErrorStatus.OK, rtcpRx.unprotect(new SrtpPacket(rtcpBuffer)));
                var recovered = new byte[rtcpBuffer.remaining()];
                rtcpBuffer.get(recovered);
                assertArrayEquals(rtcp, recovered);
            }
        }
    }

    @Test
    @DisplayName("routes direct-buffer packets through the transformer by their SSRC, whatever the buffer's byte order")
    void transformer() {
        var suite = SrtpCryptoSuite.AEAD_AES_128_GCM;
        var key = Packets.filled(16, 1);
        var salt = Packets.filled(12, 2);
        try (var tx = new SrtpTransformer(key, salt, suite); var rx = new SrtpTransformer(key, salt, suite)) {
            for (var ssrc : List.of(1L, 0xFFFFFFFFL, 0x80000000L)) {
                var plain = Packets.rtp(ssrc, 1, Packets.filled(50, 9));
                var buffer = ByteBuffer.allocateDirect(plain.length + 16).order(ByteOrder.LITTLE_ENDIAN);
                buffer.put(plain).flip();
                assertEquals(SrtpErrorStatus.OK, tx.protectRtp(new SrtpPacket(buffer)));
                assertEquals(SrtpErrorStatus.OK, rx.unprotectRtp(new SrtpPacket(buffer)));
                var recovered = new byte[buffer.remaining()];
                buffer.get(recovered);
                assertArrayEquals(plain, recovered);
            }
            assertEquals(3, rx.sourceCount());
        }
    }

    @Test
    @DisplayName("leaves a direct buffer untouched when authentication fails")
    void failedUnprotectLeavesBuffer() {
        var suite = SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80;
        try (var factory = new SrtpContextFactory(Packets.filled(16, 1), Packets.filled(14, 2), suite)) {
            var plain = Packets.rtp(SSRC, 5, Packets.filled(40, 3));
            var buffer = ByteBuffer.allocateDirect(plain.length + 10);
            buffer.put(plain).flip();
            assertEquals(SrtpErrorStatus.OK, factory.newRtpContext(SSRC).protect(new SrtpPacket(buffer)));
            buffer.put(buffer.limit() - 1, (byte) (buffer.get(buffer.limit() - 1) ^ 1));
            var before = new SrtpPacket(buffer.duplicate()).toByteArray();
            assertEquals(SrtpErrorStatus.AUTH_FAIL, factory.newRtpContext(SSRC).unprotect(new SrtpPacket(buffer)));
            assertArrayEquals(before, new SrtpPacket(buffer.duplicate()).toByteArray());
        }
    }

    @Test
    @DisplayName("refuses a read-only buffer and a direct buffer without room for the tag")
    void refusals() {
        assertThrows(ReadOnlyBufferException.class, () -> new SrtpPacket(ByteBuffer.allocate(20).asReadOnlyBuffer()));
        var packet = new SrtpPacket(ByteBuffer.allocateDirect(20));
        assertFalse(packet.hasArray());
        assertThrows(UnsupportedOperationException.class, packet::buffer);
        assertTrue(new SrtpPacket(ByteBuffer.allocate(20)).hasArray());
        try (var factory = new SrtpContextFactory(Packets.filled(16, 1), Packets.filled(14, 2),
                SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80)) {
            var buffer = ByteBuffer.allocateDirect(40);
            buffer.put(Packets.rtp(SSRC, 1, Packets.filled(28, 0))).flip();
            assertThrows(IllegalArgumentException.class, () -> factory.newRtpContext(SSRC).protect(new SrtpPacket(buffer)));
            assertEquals(40, buffer.limit());
        }
    }

    /** Builds an RTP packet with `csrcs` CSRCs and, on odd sequence numbers, a one-byte header extension. */
    static byte[] rtpWithHeader(long ssrc, int sequence, byte[] payload, int csrcs) {
        var extension = (sequence & 1) == 1 ? new byte[]{(byte) 0xBE, (byte) 0xDE, 0, 1, 0x10, 0x42, 0, 0} : new byte[0];
        var packet = new byte[12 + 4 * csrcs + extension.length + payload.length];
        var base = Packets.rtp(ssrc, sequence, new byte[0]);
        System.arraycopy(base, 0, packet, 0, 12);
        packet[0] = (byte) (0x80 | csrcs | (extension.length > 0 ? 0x10 : 0));
        for (var i = 0; i < 4 * csrcs; i++) {
            packet[12 + i] = (byte) (i + 1);
        }
        System.arraycopy(extension, 0, packet, 12 + 4 * csrcs, extension.length);
        System.arraycopy(payload, 0, packet, 12 + 4 * csrcs + extension.length, payload.length);
        return packet;
    }

    private static byte[] protectArray(SrtpCryptoContext context, byte[] plain) {
        var packet = new SrtpPacket(Arrays.copyOf(plain, plain.length + context.protectionOverhead()), 0, plain.length);
        assertEquals(SrtpErrorStatus.OK, context.protect(packet));
        return packet.toByteArray();
    }

    private static byte[] protectArray(SrtcpCryptoContext context, byte[] plain) {
        var packet = new SrtpPacket(Arrays.copyOf(plain, plain.length + context.protectionOverhead()), 0, plain.length);
        assertEquals(SrtpErrorStatus.OK, context.protect(packet));
        return packet.toByteArray();
    }
}
