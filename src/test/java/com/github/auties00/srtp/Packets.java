package com.github.auties00.srtp;

import java.util.Arrays;

/**
 * Small builders for synthetic RTP and RTCP packets used by the round-trip and replay tests.
 */
final class Packets {
    private Packets() {
    }

    /** Builds a minimal RTP packet: a 12-byte header with no CSRCs or extension, followed by the payload. */
    static byte[] rtp(long ssrc, int sequenceNumber, byte[] payload) {
        var packet = new byte[12 + payload.length];
        packet[0] = (byte) 0x80;                        // version 2, no padding, no extension, 0 CSRCs
        packet[1] = 0x60;                               // marker 0, payload type 96
        packet[2] = (byte) (sequenceNumber >>> 8);
        packet[3] = (byte) sequenceNumber;
        packet[4] = 0x11;                               // timestamp (arbitrary)
        packet[5] = 0x22;
        packet[6] = 0x33;
        packet[7] = 0x44;
        packet[8] = (byte) (ssrc >>> 24);
        packet[9] = (byte) (ssrc >>> 16);
        packet[10] = (byte) (ssrc >>> 8);
        packet[11] = (byte) ssrc;
        System.arraycopy(payload, 0, packet, 12, payload.length);
        return packet;
    }

    /** Builds a minimal RTCP sender-report packet: an 8-byte header followed by the payload. */
    static byte[] rtcp(long ssrc, byte[] payload) {
        var packet = new byte[8 + payload.length];
        packet[0] = (byte) 0x80;                        // version 2, 0 reception reports
        packet[1] = (byte) 0xC8;                         // packet type 200 (sender report)
        var lengthWords = (packet.length / 4) - 1;
        packet[2] = (byte) (lengthWords >>> 8);
        packet[3] = (byte) lengthWords;
        packet[4] = (byte) (ssrc >>> 24);
        packet[5] = (byte) (ssrc >>> 16);
        packet[6] = (byte) (ssrc >>> 8);
        packet[7] = (byte) ssrc;
        System.arraycopy(payload, 0, packet, 8, payload.length);
        return packet;
    }

    /** Returns an {@code n}-byte array filled with {@code value}. */
    static byte[] filled(int n, int value) {
        var array = new byte[n];
        Arrays.fill(array, (byte) value);
        return array;
    }
}
