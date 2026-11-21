package com.github.auties00.srtp;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.lang.management.ManagementFactory;
import java.nio.ByteBuffer;
import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * Measures the bytes allocated per protected and unprotected packet once the JIT has warmed up, through the thread
 * allocation counter of the HotSpot management bean. The bounds are loose, since allocation elimination varies
 * between JIT runs, but far below what the transforms allocated with a JDK counter mode run in place (a copy of
 * every packet), a JDK {@code Mac} (the tag), and boxed source keys.
 */
class SrtpAllocationTest {
    private static final int PAYLOAD = 1200;
    private static final int ROUNDS = 20_000;

    @Test
    @DisplayName("AES-CM with HMAC-SHA1 allocates no more than the JDK's counter-mode initialization per packet")
    void counterMode() {
        var perPacket = measure(SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80, false);
        System.out.println("AES_CM_128_HMAC_SHA1_80 protect+unprotect: " + perPacket + " B/packet");
        assertTrue(perPacket < 600, perPacket + " bytes per packet");
    }

    @Test
    @DisplayName("AES-CM with HMAC-SHA1 over a direct buffer allocates no more than over a heap array")
    void counterModeDirect() {
        var perPacket = measure(SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80, true);
        System.out.println("AES_CM_128_HMAC_SHA1_80 direct protect+unprotect: " + perPacket + " B/packet");
        assertTrue(perPacket < 600, perPacket + " bytes per packet");
    }

    @Test
    @DisplayName("AES-GCM allocates only what the JDK's GCM initialization allocates per packet")
    void galoisMode() {
        var perPacket = measure(SrtpCryptoSuite.AEAD_AES_128_GCM, true);
        System.out.println("AEAD_AES_128_GCM direct protect+unprotect: " + perPacket + " B/packet");
        assertTrue(perPacket < 2 * 1100, perPacket + " bytes per packet");
    }

    private static long measure(SrtpCryptoSuite suite, boolean direct) {
        var bean = ManagementFactory.getThreadMXBean();
        assumeTrue(bean instanceof com.sun.management.ThreadMXBean sun && sun.isThreadAllocatedMemorySupported());
        var allocation = (com.sun.management.ThreadMXBean) bean;
        allocation.setThreadAllocatedMemoryEnabled(true);
        var key = Packets.filled(suite.masterKeyLength(), 1);
        var salt = Packets.filled(suite.masterSaltLength(), 2);
        try (var tx = new SrtpTransformer(key, salt, suite); var rx = new SrtpTransformer(key, salt, suite)) {
            var plain = Packets.rtp(0x51525354L, 0, new byte[PAYLOAD]);
            var array = new byte[plain.length + 32];
            var buffer = direct ? ByteBuffer.allocateDirect(plain.length + 32) : ByteBuffer.wrap(array);
            var outbound = new SrtpPacket[1];
            var sequence = 0;
            long before = 0;
            for (var round = 0; round < 3 * ROUNDS; round++) {
                if (round == 2 * ROUNDS) {
                    before = allocation.getCurrentThreadAllocatedBytes();
                }
                plain[2] = (byte) (sequence >>> 8);
                plain[3] = (byte) sequence;
                sequence = (sequence + 1) & 0xFFFF;
                buffer.clear();
                buffer.put(plain).flip();
                outbound[0] = new SrtpPacket(buffer);
                assertEquals(SrtpErrorStatus.OK, tx.protectRtp(outbound[0]));
                assertEquals(SrtpErrorStatus.OK, rx.unprotectRtp(new SrtpPacket(buffer)));
            }
            var allocated = allocation.getCurrentThreadAllocatedBytes() - before;
            assertTrue(Arrays.equals(plain, 0, plain.length, outbound[0].toByteArray(), 0, plain.length));
            return allocated / ROUNDS;
        }
    }
}
