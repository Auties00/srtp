package com.github.auties00.srtp;

import org.junit.jupiter.api.Test;

import java.lang.foreign.ValueLayout;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Checks the two ways of reading a packet's live region: the copying {@code toByteArray} and the read-only
 * {@code toMemorySegment} view.
 */
class SrtpPacketTest {
    @Test
    void toMemorySegmentIsAReadOnlyViewOfTheLiveRegion() {
        var backing = new byte[]{0, 1, 2, 3, 4, 5, 6, 7};
        var packet = new SrtpPacket(backing, 2, 4);

        var segment = packet.toMemorySegment();
        assertEquals(4, segment.byteSize());
        assertTrue(segment.isReadOnly());
        assertArrayEquals(new byte[]{2, 3, 4, 5}, segment.toArray(ValueLayout.JAVA_BYTE));
        assertArrayEquals(packet.toByteArray(), segment.toArray(ValueLayout.JAVA_BYTE));
    }
}
