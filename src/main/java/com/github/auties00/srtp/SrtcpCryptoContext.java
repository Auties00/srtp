package com.github.auties00.srtp;

import com.github.auties00.srtp.internal.ConstantTime;
import com.github.auties00.srtp.internal.GcmCipher;
import com.github.auties00.srtp.internal.ReplayWindow;
import com.github.auties00.srtp.internal.RtpUtils;
import com.github.auties00.srtp.internal.SessionKeys;
import com.github.auties00.srtp.internal.SrtcpUtils;
import com.github.auties00.srtp.internal.SrtpKeyDerivation;

import java.util.Arrays;

/**
 * Protects and unprotects the RTCP packets of a single synchronization source (RFC 3711, RFC 7714).
 *
 * <p>Unlike RTP, SRTCP carries its own explicit 31-bit index and an encryption flag in a trailing word, so
 * there is no rollover counter to reconstruct. A sender increments the index for every packet; a receiver
 * reads it from the wire and guards against replays with a sliding window of
 * {@link SrtpPolicy#replayWindowSize()} packets. It is obtained from a {@link SrtpContextFactory} and driven by one thread at a time.
 */
public final class SrtcpCryptoContext extends BaseSrtpCryptoContext {
    /** The SRTCP index the next protected packet carries, from 0; negative once all {@code 2^31} are used. */
    private int nextSendIndex;

    private boolean indexInitialized;
    private int highestIndex;
    /** The indices accepted near the highest one, sized by the policy. */
    private final ReplayWindow replayWindow;

    private final byte[] indexBuffer = new byte[4];

    SrtcpCryptoContext(long ssrc, SrtpPolicy policy, SessionKeys keys,
                       byte[] masterKey, byte[] masterSalt, long keyDerivationRate) {
        super(ssrc, policy, keys, masterKey, masterSalt, keyDerivationRate);
        this.replayWindow = new ReplayWindow(policy.replayWindowSize());
    }

    @Override
    SessionKeys deriveSessionKeys(byte[] masterKey, byte[] masterSalt, SrtpPolicy policy, long interval) {
        return SrtpKeyDerivation.deriveRtcp(masterKey, masterSalt, policy, interval);
    }

    @Override
    void resetStream() {
        nextSendIndex = 0;
        indexInitialized = false;
        highestIndex = 0;
        replayWindow.clear();
    }

    @Override
    long retiredIndex() {
        return indexInitialized ? highestIndex : -1;
    }

    @Override
    long retiredWindow() {
        return replayWindow.recent(highestIndex);
    }

    @Override
    void resumeStream(long index, long window) {
        indexInitialized = true;
        highestIndex = (int) index;
        replayWindow.resume(index, window);
    }

    @Override
    public int protectionOverhead() {
        return tagLength + SrtcpUtils.INDEX_LENGTH;
    }

    /**
     * Encrypts and authenticates an RTCP packet in place, turning it into an SRTCP packet. The packet grows
     * by the index word and the tag.
     *
     * <p>Under AES-GCM, and under GMAC authentication without encryption, the packet is laid out as RFC 7714
     * section 9.1 requires: the tag precedes the index word. Under the RFC 3711 transforms the index word precedes
     * the tag.
     *
     * @param packet the RTCP packet to protect
     * @return {@link SrtpErrorStatus#OK} on success, {@link SrtpErrorStatus#KEY_EXPIRED} once the 31-bit index
     * space is used up, or another failure status that tells the caller to drop it
     */
    public SrtpErrorStatus protect(SrtpPacket packet) {
        if (!packet.hasArray()) {
            var staged = stageIn(packet, protectionOverhead());
            var status = protectArray(staged);
            if (status == SrtpErrorStatus.OK) {
                stageOut(packet, staged);
            }
            return status;
        }
        return protectArray(packet);
    }

    private SrtpErrorStatus protectArray(SrtpPacket packet) {
        var buffer = packet.buffer();
        var offset = packet.offset();
        var length = packet.length();
        if (length < SrtcpUtils.HEADER_LENGTH) {
            return SrtpErrorStatus.INVALID_PACKET;
        }
        packet.requireTailroom(protectionOverhead());

        var index = nextIndex();
        if (index < 0) {
            return SrtpErrorStatus.KEY_EXPIRED;
        }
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

        if (policy.authentication() == SrtpPolicy.Authentication.AES_GCM) {
            // GMAC only: the whole packet and the index word are authenticated, the tag sits before the index word
            RtpUtils.writeInt(indexBuffer, 0, indexWord);
            if (policy.encryption() == SrtpPolicy.Encryption.AES_CTR) {
                buildCounterModeIv(index);
                ctrCipher.process(iv, buffer, offset + SrtcpUtils.HEADER_LENGTH, length - SrtcpUtils.HEADER_LENGTH);
            } else if (policy.encryption() == SrtpPolicy.Encryption.AES_F8) {
                buildF8Iv(buffer, offset, indexWord);
                f8Cipher.process(iv, buffer, offset + SrtcpUtils.HEADER_LENGTH, length - SrtcpUtils.HEADER_LENGTH);
            }
            buildGaloisModeIv(index);
            gcmCipher.initEncrypt(iv);
            gcmCipher.updateAssociatedData(buffer, offset, length);
            gcmCipher.updateAssociatedData(indexBuffer, 0, 4);
            gcmCipher.doFinal(buffer, offset + length, 0, offset + length);
            RtpUtils.writeInt(buffer, offset + length + tagLength, indexWord);
            packet.growLength(tagLength + 4);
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
        }
        return SrtpErrorStatus.OK;
    }

    /**
     * Authenticates and decrypts an SRTCP packet in place, turning it back into an RTCP packet. The packet
     * shrinks by the index word and the tag.
     *
     * <p>A packet whose index word has the encryption flag clear was authenticated but not encrypted by its sender,
     * which RFC 3711 and RFC 7714 both allow; its payload is left as it is.
     *
     * @param packet the SRTCP packet to unprotect
     * @return {@link SrtpErrorStatus#OK} on success, or a failure status that tells the caller to drop it
     */
    public SrtpErrorStatus unprotect(SrtpPacket packet) {
        if (!packet.hasArray()) {
            var staged = stageIn(packet, 0);
            var status = unprotectArray(staged);
            if (status == SrtpErrorStatus.OK) {
                stageOut(packet, staged);
            }
            return status;
        }
        return unprotectArray(packet);
    }

    private SrtpErrorStatus unprotectArray(SrtpPacket packet) {
        if (gcmCipher != null) {
            return unprotectGalois(packet);
        }
        var buffer = packet.buffer();
        var offset = packet.offset();
        var length = packet.length();
        if (length < SrtcpUtils.HEADER_LENGTH + 4 + tagLength) {
            return SrtpErrorStatus.INVALID_PACKET;
        }
        var indexWord = RtpUtils.readInt(buffer, offset + length - tagLength - 4);
        var index = indexWord & SrtcpUtils.INDEX_MASK;
        var encrypted = (indexWord & SrtcpUtils.ENCRYPTED_FLAG) != 0;
        if (encrypted && policy.encryption() == SrtpPolicy.Encryption.NULL) {
            // the flag claims an encryption this policy has no key for
            return SrtpErrorStatus.INVALID_PACKET;
        }
        if (policy.receiveReplayProtection()) {
            var replay = checkReplay(index);
            if (replay != SrtpErrorStatus.OK) {
                return replay;
            }
        }
        if (!selectInboundInterval(index)) {
            return SrtpErrorStatus.AUTH_FAIL;
        }
        if (hmac != null) {
            var authenticatedLength = length - tagLength;
            hmac.computeTag(buffer, offset, authenticatedLength, null, computedTag, 0);
            if (!ConstantTime.equals(computedTag, 0, buffer, offset + authenticatedLength, tagLength)) {
                return SrtpErrorStatus.AUTH_FAIL;
            }
        }
        var payloadLength = length - tagLength - 4 - SrtcpUtils.HEADER_LENGTH;
        if (encrypted && policy.encryption() == SrtpPolicy.Encryption.AES_CTR) {
            buildCounterModeIv(index);
            ctrCipher.process(iv, buffer, offset + SrtcpUtils.HEADER_LENGTH, payloadLength);
        } else if (encrypted && policy.encryption() == SrtpPolicy.Encryption.AES_F8) {
            buildF8Iv(buffer, offset, indexWord);
            f8Cipher.process(iv, buffer, offset + SrtcpUtils.HEADER_LENGTH, payloadLength);
        }
        packet.shrinkLength(tagLength + 4);
        updateReplay(index);
        return SrtpErrorStatus.OK;
    }

    /**
     * Unprotects a packet laid out as RFC 7714 section 9.1 requires, the tag before the index word: one encrypted
     * with AES-GCM, or one only tagged, with the encryption flag clear, under AES-GCM or GMAC authentication.
     */
    private SrtpErrorStatus unprotectGalois(SrtpPacket packet) {
        var buffer = packet.buffer();
        var offset = packet.offset();
        var length = packet.length();
        if (length < SrtcpUtils.HEADER_LENGTH + tagLength + 4) {
            return SrtpErrorStatus.INVALID_PACKET;
        }
        var indexOffset = offset + length - 4;
        var indexWord = RtpUtils.readInt(buffer, indexOffset);
        var index = indexWord & SrtcpUtils.INDEX_MASK;
        var encrypted = (indexWord & SrtcpUtils.ENCRYPTED_FLAG) != 0;
        if (encrypted && policy.encryption() == SrtpPolicy.Encryption.NULL) {
            // the flag claims an encryption this policy has no key for
            return SrtpErrorStatus.INVALID_PACKET;
        }
        if (policy.receiveReplayProtection()) {
            var replay = checkReplay(index);
            if (replay != SrtpErrorStatus.OK) {
                return replay;
            }
        }
        if (!selectInboundInterval(index)) {
            return SrtpErrorStatus.AUTH_FAIL;
        }
        var bodyLength = length - SrtcpUtils.HEADER_LENGTH - tagLength - 4;
        buildGaloisModeIv(index);
        gcmCipher.initDecrypt(iv);
        int result;
        if (encrypted && policy.encryption() == SrtpPolicy.Encryption.AES_GCM) {
            gcmCipher.updateAssociatedData(buffer, offset, SrtcpUtils.HEADER_LENGTH);
            gcmCipher.updateAssociatedData(buffer, indexOffset, 4);
            result = gcmCipher.doFinal(buffer, offset + SrtcpUtils.HEADER_LENGTH, bodyLength + tagLength,
                    offset + SrtcpUtils.HEADER_LENGTH);
        } else {
            var authenticatedLength = length - tagLength - 4;
            gcmCipher.updateAssociatedData(buffer, offset, authenticatedLength);
            gcmCipher.updateAssociatedData(buffer, indexOffset, 4);
            result = gcmCipher.doFinal(buffer, offset + authenticatedLength, tagLength, offset + authenticatedLength);
            if (result >= 0 && encrypted) {
                if (policy.encryption() == SrtpPolicy.Encryption.AES_CTR) {
                    buildCounterModeIv(index);
                    ctrCipher.process(iv, buffer, offset + SrtcpUtils.HEADER_LENGTH, bodyLength);
                } else if (policy.encryption() == SrtpPolicy.Encryption.AES_F8) {
                    buildF8Iv(buffer, offset, indexWord);
                    f8Cipher.process(iv, buffer, offset + SrtcpUtils.HEADER_LENGTH, bodyLength);
                }
            }
        }
        if (result < 0) {
            return SrtpErrorStatus.AUTH_FAIL;
        }
        packet.shrinkLength(tagLength + 4);
        updateReplay(index);
        return SrtpErrorStatus.OK;
    }

    /** Makes {@code index}, between 0 and {@code 2^31 - 1}, the next SRTCP index to send; for tests only. */
    void setNextIndexForTesting(int index) {
        nextSendIndex = index;
    }

    /** {@return the next SRTCP index to send, or -1 once the 31-bit index space is used up} */
    private int nextIndex() {
        var index = nextSendIndex;
        if (index < 0) {
            return -1;
        }
        // RFC 3711 section 3.4: the first packet carries index 0; past 2^31 - 1 the field wraps negative
        nextSendIndex = index + 1;
        return index;
    }

    private SrtpErrorStatus checkReplay(int index) {
        if (!indexInitialized) {
            return SrtpErrorStatus.OK;
        }
        var delta = (long) index - highestIndex;
        if (delta > 0) {
            return SrtpErrorStatus.OK;
        }
        if (-delta >= replayWindow.size()) {
            return SrtpErrorStatus.REPLAY_OLD;
        }
        if (replayWindow.contains(index)) {
            return SrtpErrorStatus.REPLAY_FAIL;
        }
        return SrtpErrorStatus.OK;
    }

    private void updateReplay(int index) {
        commitInterval();
        if (!indexInitialized) {
            indexInitialized = true;
            highestIndex = index;
            replayWindow.clear();
            replayWindow.mark(index);
            return;
        }
        var delta = (long) index - highestIndex;
        if (delta > 0) {
            replayWindow.advance(highestIndex, index);
            highestIndex = index;
        } else if (-delta < replayWindow.size()) {
            replayWindow.mark(index);
        }
    }

    private void buildCounterModeIv(int index) {
        var salt = this.salt;
        System.arraycopy(salt, 0, iv, 0, salt.length);
        Arrays.fill(iv, Math.min(salt.length, 14), 16, (byte) 0);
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
        var salt = this.salt;
        System.arraycopy(salt, 0, iv, 0, salt.length);
        if (salt.length < 12) {
            Arrays.fill(iv, salt.length, 12, (byte) 0);
        }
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
