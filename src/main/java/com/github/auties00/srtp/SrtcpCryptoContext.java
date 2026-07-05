package com.github.auties00.srtp;

import com.github.auties00.srtp.internal.ConstantTime;
import com.github.auties00.srtp.internal.GcmCipher;
import com.github.auties00.srtp.internal.RtpUtils;
import com.github.auties00.srtp.internal.SessionKeys;
import com.github.auties00.srtp.internal.SrtcpUtils;
import com.github.auties00.srtp.internal.SrtpKeyDerivation;

/**
 * Protects and unprotects the RTCP packets of a single synchronization source (RFC 3711, RFC 7714).
 *
 * <p>Unlike RTP, SRTCP carries its own explicit 31-bit index and an encryption flag in a trailing word, so
 * there is no rollover counter to reconstruct. A sender increments the index for every packet; a receiver
 * reads it from the wire and guards against replays with a sliding {@value #REPLAY_WINDOW_SIZE}-packet
 * window. It is obtained from a {@link SrtpContextFactory} and driven by one thread at a time.
 */
public final class SrtcpCryptoContext extends BaseSrtpCryptoContext {
    private int sentIndex;

    private boolean indexInitialized;
    private int highestIndex;
    private long replayWindow;

    private final byte[] indexBuffer = new byte[4];

    SrtcpCryptoContext(long ssrc, SrtpPolicy policy, SessionKeys keys,
                       byte[] masterKey, byte[] masterSalt, long keyDerivationRate) {
        super(ssrc, policy, keys, masterKey, masterSalt, keyDerivationRate);
    }

    @Override
    SessionKeys deriveSessionKeys(byte[] masterKey, byte[] masterSalt, SrtpPolicy policy, long interval) {
        return SrtpKeyDerivation.deriveRtcp(masterKey, masterSalt, policy, interval);
    }

    @Override
    public int protectionOverhead() {
        return tagLength + SrtcpUtils.INDEX_LENGTH;
    }

    /**
     * Encrypts and authenticates an RTCP packet in place, turning it into an SRTCP packet. The packet grows
     * by the index word and the tag.
     *
     * @param packet the RTCP packet to protect
     * @return {@link SrtpErrorStatus#OK} on success, or a failure status that tells the caller to drop it
     */
    public SrtpErrorStatus protect(SrtpPacket packet) {
        var buffer = packet.buffer();
        var offset = packet.offset();
        var length = packet.length();
        if (length < SrtcpUtils.HEADER_LENGTH) {
            return SrtpErrorStatus.INVALID_PACKET;
        }
        packet.requireTailroom(protectionOverhead());

        var index = nextIndex();
        selectInterval(index);
        var encrypt = policy.encryption() != SrtpPolicy.Encryption.NULL;
        var indexWord = (encrypt ? SrtcpUtils.ENCRYPTED_FLAG : 0) | index;

        if (policy.encryption() == SrtpPolicy.Encryption.AES_GCM) {
            RtpUtils.writeInt(indexBuffer, 0, indexWord);
            buildGaloisModeIv(index);
            gcmCipher.initEncrypt(iv);
            gcmCipher.updateAssociatedData(buffer, offset, SrtcpUtils.HEADER_LENGTH);
            gcmCipher.updateAssociatedData(indexBuffer, 0, 4);
            var written = gcmCipher.doFinal(buffer, offset + SrtcpUtils.HEADER_LENGTH,
                    length - SrtcpUtils.HEADER_LENGTH, offset + SrtcpUtils.HEADER_LENGTH);
            RtpUtils.writeInt(buffer, offset + SrtcpUtils.HEADER_LENGTH + written, indexWord);
            packet.growLength(GcmCipher.TAG_LENGTH + 4);
            return SrtpErrorStatus.OK;
        }

        if (policy.encryption() == SrtpPolicy.Encryption.AES_CTR) {
            buildCounterModeIv(index);
            ctrCipher.process(iv, buffer, offset + SrtcpUtils.HEADER_LENGTH,
                    length - SrtcpUtils.HEADER_LENGTH);
        } else if (policy.encryption() == SrtpPolicy.Encryption.AES_F8) {
            buildF8Iv(buffer, offset, indexWord);
            f8Cipher.process(iv, buffer, offset + SrtcpUtils.HEADER_LENGTH,
                    length - SrtcpUtils.HEADER_LENGTH);
        }

        RtpUtils.writeInt(buffer, offset + length, indexWord);
        packet.growLength(4);

        if (hmac != null) {
            var authenticatedLength = packet.length();
            hmac.computeTag(buffer, offset, authenticatedLength, null, buffer, offset + authenticatedLength);
            packet.growLength(tagLength);
        } else if (policy.authentication() == SrtpPolicy.Authentication.AES_GCM) {
            var authenticatedLength = packet.length();
            buildGaloisModeIv(index);
            gcmCipher.initEncrypt(iv);
            gcmCipher.updateAssociatedData(buffer, offset, authenticatedLength);
            gcmCipher.doFinal(buffer, offset + authenticatedLength, 0, offset + authenticatedLength);
            packet.growLength(tagLength);
        }

        return SrtpErrorStatus.OK;
    }

    /**
     * Authenticates and decrypts an SRTCP packet in place, turning it back into an RTCP packet. The packet
     * shrinks by the index word and the tag.
     *
     * @param packet the SRTCP packet to unprotect
     * @return {@link SrtpErrorStatus#OK} on success, or a failure status that tells the caller to drop it
     */
    public SrtpErrorStatus unprotect(SrtpPacket packet) {
        var buffer = packet.buffer();
        var offset = packet.offset();
        var length = packet.length();

        if (keyDerivationRate != 0) {
            var indexPosition = policy.encryption() == SrtpPolicy.Encryption.AES_GCM
                    ? offset + length - SrtcpUtils.INDEX_LENGTH
                    : offset + length - tagLength - SrtcpUtils.INDEX_LENGTH;
            if (indexPosition >= offset + SrtcpUtils.HEADER_LENGTH) {
                selectInterval(RtpUtils.readInt(buffer, indexPosition) & SrtcpUtils.INDEX_MASK);
            }
        }

        if (policy.encryption() == SrtpPolicy.Encryption.AES_GCM) {
            if (length < SrtcpUtils.HEADER_LENGTH + GcmCipher.TAG_LENGTH + 4) {
                return SrtpErrorStatus.INVALID_PACKET;
            }
            var indexWord = RtpUtils.readInt(buffer, offset + length - 4);
            var index = indexWord & SrtcpUtils.INDEX_MASK;
            if (policy.receiveReplayProtection()) {
                var replay = checkReplay(index);
                if (replay != SrtpErrorStatus.OK) {
                    return replay;
                }
            }
            buildGaloisModeIv(index);
            gcmCipher.initDecrypt(iv);
            gcmCipher.updateAssociatedData(buffer, offset, SrtcpUtils.HEADER_LENGTH);
            gcmCipher.updateAssociatedData(buffer, offset + length - 4, 4);
            var dataLength = length - SrtcpUtils.HEADER_LENGTH - 4;
            var result = gcmCipher.doFinal(buffer, offset + SrtcpUtils.HEADER_LENGTH, dataLength,
                    offset + SrtcpUtils.HEADER_LENGTH);
            if (result < 0) {
                return SrtpErrorStatus.AUTH_FAIL;
            }
            packet.shrinkLength(GcmCipher.TAG_LENGTH + 4);
            updateReplay(index);
            return SrtpErrorStatus.OK;
        }

        if (length < SrtcpUtils.HEADER_LENGTH + 4 + tagLength) {
            return SrtpErrorStatus.INVALID_PACKET;
        }
        if (hmac != null) {
            var authenticatedLength = length - tagLength;
            hmac.computeTag(buffer, offset, authenticatedLength, null, computedTag, 0);
            if (!ConstantTime.equals(computedTag, 0, buffer, offset + authenticatedLength, tagLength)) {
                return SrtpErrorStatus.AUTH_FAIL;
            }
            packet.shrinkLength(tagLength);
            length = packet.length();
        } else if (policy.authentication() == SrtpPolicy.Authentication.AES_GCM) {
            var authenticatedLength = length - tagLength;
            var gmacIndex = RtpUtils.readInt(buffer, offset + authenticatedLength - 4) & SrtcpUtils.INDEX_MASK;
            buildGaloisModeIv(gmacIndex);
            gcmCipher.initDecrypt(iv);
            gcmCipher.updateAssociatedData(buffer, offset, authenticatedLength);
            var result = gcmCipher.doFinal(buffer, offset + authenticatedLength, tagLength,
                    offset + authenticatedLength);
            if (result < 0) {
                return SrtpErrorStatus.AUTH_FAIL;
            }
            packet.shrinkLength(tagLength);
            length = packet.length();
        }

        var indexWord = RtpUtils.readInt(buffer, offset + length - 4);
        var index = indexWord & SrtcpUtils.INDEX_MASK;
        var encrypted = (indexWord & SrtcpUtils.ENCRYPTED_FLAG) != 0;
        if (policy.receiveReplayProtection()) {
            var replay = checkReplay(index);
            if (replay != SrtpErrorStatus.OK) {
                return replay;
            }
        }
        if (encrypted && policy.encryption() == SrtpPolicy.Encryption.AES_CTR) {
            buildCounterModeIv(index);
            ctrCipher.process(iv, buffer, offset + SrtcpUtils.HEADER_LENGTH,
                    length - SrtcpUtils.HEADER_LENGTH - 4);
        } else if (encrypted && policy.encryption() == SrtpPolicy.Encryption.AES_F8) {
            buildF8Iv(buffer, offset, indexWord);
            f8Cipher.process(iv, buffer, offset + SrtcpUtils.HEADER_LENGTH,
                    length - SrtcpUtils.HEADER_LENGTH - 4);
        }
        packet.shrinkLength(4);
        updateReplay(index);
        return SrtpErrorStatus.OK;
    }

    private int nextIndex() {
        sentIndex = (sentIndex + 1) & SrtcpUtils.INDEX_MASK;
        return sentIndex;
    }

    private SrtpErrorStatus checkReplay(int index) {
        if (!indexInitialized) {
            return SrtpErrorStatus.OK;
        }
        var delta = (long) index - highestIndex;
        if (delta > 0) {
            return SrtpErrorStatus.OK;
        }
        if (-delta >= REPLAY_WINDOW_SIZE) {
            return SrtpErrorStatus.REPLAY_OLD;
        }
        if (((replayWindow >>> -delta) & 1L) != 0) {
            return SrtpErrorStatus.REPLAY_FAIL;
        }
        return SrtpErrorStatus.OK;
    }

    private void updateReplay(int index) {
        if (!indexInitialized) {
            indexInitialized = true;
            highestIndex = index;
            replayWindow = 1L;
            return;
        }
        var delta = (long) index - highestIndex;
        if (delta > 0) {
            replayWindow = delta < REPLAY_WINDOW_SIZE ? (replayWindow << delta) | 1L : 1L;
            highestIndex = index;
        } else {
            replayWindow |= 1L << -delta;
        }
    }

    private void buildCounterModeIv(int index) {
        var salt = keys.salt();
        System.arraycopy(salt, 0, iv, 0, salt.length);
        iv[14] = 0;
        iv[15] = 0;
        iv[4] ^= (byte) (ssrc >>> 24);
        iv[5] ^= (byte) (ssrc >>> 16);
        iv[6] ^= (byte) (ssrc >>> 8);
        iv[7] ^= (byte) ssrc;
        iv[10] ^= (byte) (index >>> 24);
        iv[11] ^= (byte) (index >>> 16);
        iv[12] ^= (byte) (index >>> 8);
        iv[13] ^= (byte) index;
    }

    private void buildGaloisModeIv(int index) {
        var salt = keys.salt();
        System.arraycopy(salt, 0, iv, 0, salt.length);
        iv[2] ^= (byte) (ssrc >>> 24);
        iv[3] ^= (byte) (ssrc >>> 16);
        iv[4] ^= (byte) (ssrc >>> 8);
        iv[5] ^= (byte) ssrc;
        iv[8] ^= (byte) (index >>> 24);
        iv[9] ^= (byte) (index >>> 16);
        iv[10] ^= (byte) (index >>> 8);
        iv[11] ^= (byte) index;
    }

    private void buildF8Iv(byte[] buffer, int offset, int indexWord) {
        iv[0] = 0;
        iv[1] = 0;
        iv[2] = 0;
        iv[3] = 0;
        RtpUtils.writeInt(iv, 4, indexWord);
        iv[8] = buffer[offset];
        iv[9] = buffer[offset + 1];
        iv[10] = buffer[offset + 2];
        iv[11] = buffer[offset + 3];
        System.arraycopy(buffer, offset + 4, iv, 12, 4);
    }
}
