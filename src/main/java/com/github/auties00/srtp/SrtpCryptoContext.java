package com.github.auties00.srtp;

import com.github.auties00.srtp.internal.ConstantTime;
import com.github.auties00.srtp.internal.GcmCipher;
import com.github.auties00.srtp.internal.RtpUtils;
import com.github.auties00.srtp.internal.SessionKeys;
import com.github.auties00.srtp.internal.SrtpKeyDerivation;

/**
 * Protects and unprotects the RTP packets of a single synchronization source (RFC 3711, RFC 7714).
 *
 * <p>A context tracks the 48-bit packet index, reconstructing the rollover counter from the 16-bit sequence
 * number on the wire, and guards a receiver against replays with a sliding {@value #REPLAY_WINDOW_SIZE}-packet
 * window. It is obtained from a {@link SrtpContextFactory} and driven by one thread at a time.
 */
public final class SrtpCryptoContext extends BaseSrtpCryptoContext {
    private static final int SEQUENCE_MIDPOINT = 1 << 15;

    private int rollover;
    private int highestSequence;
    private boolean sequenceInitialized;
    private int guessedRollover;
    private long replayWindow;

    private final byte[] rolloverBuffer = new byte[4];
    private byte[] cryptexScratch = new byte[0];

    SrtpCryptoContext(long ssrc, int rollover, SrtpPolicy policy, SessionKeys keys,
                      byte[] masterKey, byte[] masterSalt, long keyDerivationRate) {
        super(ssrc, policy, keys, masterKey, masterSalt, keyDerivationRate);
        this.rollover = rollover;
    }

    @Override
    SessionKeys deriveSessionKeys(byte[] masterKey, byte[] masterSalt, SrtpPolicy policy, long interval) {
        return SrtpKeyDerivation.deriveRtp(masterKey, masterSalt, policy, interval);
    }

    @Override
    public int protectionOverhead() {
        // cryptex may also insert a four-byte empty extension when CSRCs are present without one
        return policy.cryptex() ? tagLength + 4 : tagLength;
    }

    /**
     * Encrypts and authenticates an RTP packet in place, turning it into an SRTP packet. The packet grows by
     * the tag length.
     *
     * @param packet the RTP packet to protect
     * @return {@link SrtpErrorStatus#OK} on success, or a failure status that tells the caller to drop it
     */
    public SrtpErrorStatus protect(SrtpPacket packet) {
        if (policy.cryptex()) {
            return protectCryptex(packet);
        }
        var buffer = packet.buffer();
        var offset = packet.offset();
        var length = packet.length();

        var headerLength = RtpUtils.headerLength(buffer, offset, length);
        if (headerLength < 0) {
            return SrtpErrorStatus.INVALID_PACKET;
        }
        packet.requireTailroom(protectionOverhead());
        var sequenceNumber = RtpUtils.sequenceNumber(buffer, offset);
        var index = guessIndex(sequenceNumber);
        selectInterval(index);

        switch (policy.encryption()) {
            case AES_CTR -> {
                buildCounterModeIv(index);
                ctrCipher.process(iv, buffer, offset + headerLength, length - headerLength);
            }
            case AES_F8 -> {
                buildF8Iv(buffer, offset, guessedRollover);
                f8Cipher.process(iv, buffer, offset + headerLength, length - headerLength);
            }
            case AES_GCM -> {
                buildGaloisModeIv(guessedRollover, sequenceNumber);
                gcmCipher.initEncrypt(iv);
                gcmCipher.updateAssociatedData(buffer, offset, headerLength);
                gcmCipher.doFinal(buffer, offset + headerLength, length - headerLength, offset + headerLength);
                packet.growLength(GcmCipher.TAG_LENGTH);
            }
            case NULL -> {
                // no confidentiality
            }
        }

        if (hmac != null) {
            var authenticatedLength = packet.length();
            writeRollover(guessedRollover);
            hmac.computeTag(buffer, offset, authenticatedLength, rolloverBuffer, buffer,
                    offset + authenticatedLength);
            packet.growLength(tagLength);
        } else if (policy.authentication() == SrtpPolicy.Authentication.AES_GCM) {
            var authenticatedLength = packet.length();
            buildGaloisModeIv(guessedRollover, sequenceNumber);
            gcmCipher.initEncrypt(iv);
            gcmCipher.updateAssociatedData(buffer, offset, authenticatedLength);
            gcmCipher.doFinal(buffer, offset + authenticatedLength, 0, offset + authenticatedLength);
            packet.growLength(tagLength);
        }

        update(sequenceNumber, index);
        return SrtpErrorStatus.OK;
    }

    /**
     * Authenticates and decrypts an SRTP packet in place, turning it back into an RTP packet. The packet
     * shrinks by the tag length.
     *
     * @param packet the SRTP packet to unprotect
     * @return {@link SrtpErrorStatus#OK} on success, or a failure status that tells the caller to drop it
     */
    public SrtpErrorStatus unprotect(SrtpPacket packet) {
        if (policy.cryptex()) {
            return unprotectCryptex(packet);
        }
        var buffer = packet.buffer();
        var offset = packet.offset();
        var length = packet.length();

        var headerLength = RtpUtils.headerLength(buffer, offset, length);
        if (headerLength < 0) {
            return SrtpErrorStatus.INVALID_PACKET;
        }
        var sequenceNumber = RtpUtils.sequenceNumber(buffer, offset);
        var index = guessIndex(sequenceNumber);
        selectInterval(index);

        if (policy.receiveReplayProtection()) {
            var replay = checkReplay(index);
            if (replay != SrtpErrorStatus.OK) {
                return replay;
            }
        }

        if (policy.encryption() == SrtpPolicy.Encryption.AES_GCM) {
            var dataLength = length - headerLength;
            if (dataLength < GcmCipher.TAG_LENGTH) {
                return SrtpErrorStatus.INVALID_PACKET;
            }
            buildGaloisModeIv(guessedRollover, sequenceNumber);
            gcmCipher.initDecrypt(iv);
            gcmCipher.updateAssociatedData(buffer, offset, headerLength);
            var result = gcmCipher.doFinal(buffer, offset + headerLength, dataLength, offset + headerLength);
            if (result < 0) {
                return SrtpErrorStatus.AUTH_FAIL;
            }
            packet.shrinkLength(GcmCipher.TAG_LENGTH);
        } else {
            if (hmac != null) {
                if (length < headerLength + tagLength) {
                    return SrtpErrorStatus.INVALID_PACKET;
                }
                var authenticatedLength = length - tagLength;
                writeRollover(guessedRollover);
                hmac.computeTag(buffer, offset, authenticatedLength, rolloverBuffer, computedTag, 0);
                if (!ConstantTime.equals(computedTag, 0, buffer, offset + authenticatedLength, tagLength)) {
                    return SrtpErrorStatus.AUTH_FAIL;
                }
                packet.shrinkLength(tagLength);
                length = packet.length();
            } else if (policy.authentication() == SrtpPolicy.Authentication.AES_GCM) {
                if (length < headerLength + tagLength) {
                    return SrtpErrorStatus.INVALID_PACKET;
                }
                var authenticatedLength = length - tagLength;
                buildGaloisModeIv(guessedRollover, sequenceNumber);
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
            if (policy.encryption() == SrtpPolicy.Encryption.AES_CTR) {
                buildCounterModeIv(index);
                ctrCipher.process(iv, buffer, offset + headerLength, length - headerLength);
            } else if (policy.encryption() == SrtpPolicy.Encryption.AES_F8) {
                buildF8Iv(buffer, offset, guessedRollover);
                f8Cipher.process(iv, buffer, offset + headerLength, length - headerLength);
            }
        }

        update(sequenceNumber, index);
        return SrtpErrorStatus.OK;
    }

    private long guessIndex(int sequenceNumber) {
        if (!sequenceInitialized) {
            sequenceInitialized = true;
            highestSequence = sequenceNumber;
        }
        if (highestSequence < SEQUENCE_MIDPOINT) {
            guessedRollover = sequenceNumber - highestSequence > SEQUENCE_MIDPOINT ? rollover - 1 : rollover;
        } else {
            guessedRollover = highestSequence - SEQUENCE_MIDPOINT > sequenceNumber ? rollover + 1 : rollover;
        }
        return ((long) guessedRollover << 16) | sequenceNumber;
    }

    private SrtpErrorStatus checkReplay(long guessedIndex) {
        var localIndex = ((long) rollover << 16) | highestSequence;
        var delta = guessedIndex - localIndex;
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

    private void update(int sequenceNumber, long guessedIndex) {
        var localIndex = ((long) rollover << 16) | highestSequence;
        var delta = guessedIndex - localIndex;
        if (delta > 0) {
            replayWindow = delta < REPLAY_WINDOW_SIZE ? (replayWindow << delta) | 1L : 1L;
        } else {
            replayWindow |= 1L << -delta;
        }
        if (sequenceNumber > highestSequence) {
            highestSequence = sequenceNumber;
        }
        if (guessedRollover > rollover) {
            rollover = guessedRollover;
            highestSequence = sequenceNumber;
        }
    }

    private void buildCounterModeIv(long index) {
        var salt = keys.salt();
        System.arraycopy(salt, 0, iv, 0, salt.length);
        iv[14] = 0;
        iv[15] = 0;
        iv[4] ^= (byte) (ssrc >>> 24);
        iv[5] ^= (byte) (ssrc >>> 16);
        iv[6] ^= (byte) (ssrc >>> 8);
        iv[7] ^= (byte) ssrc;
        iv[8] ^= (byte) (index >>> 40);
        iv[9] ^= (byte) (index >>> 32);
        iv[10] ^= (byte) (index >>> 24);
        iv[11] ^= (byte) (index >>> 16);
        iv[12] ^= (byte) (index >>> 8);
        iv[13] ^= (byte) index;
    }

    private void buildGaloisModeIv(int rolloverCounter, int sequenceNumber) {
        var salt = keys.salt();
        System.arraycopy(salt, 0, iv, 0, salt.length);
        iv[2] ^= (byte) (ssrc >>> 24);
        iv[3] ^= (byte) (ssrc >>> 16);
        iv[4] ^= (byte) (ssrc >>> 8);
        iv[5] ^= (byte) ssrc;
        iv[6] ^= (byte) (rolloverCounter >>> 24);
        iv[7] ^= (byte) (rolloverCounter >>> 16);
        iv[8] ^= (byte) (rolloverCounter >>> 8);
        iv[9] ^= (byte) rolloverCounter;
        iv[10] ^= (byte) (sequenceNumber >>> 8);
        iv[11] ^= (byte) sequenceNumber;
    }

    private void buildF8Iv(byte[] buffer, int offset, int rolloverCounter) {
        iv[0] = 0;
        System.arraycopy(buffer, offset + 1, iv, 1, 11);
        RtpUtils.writeInt(iv, 12, rolloverCounter);
    }

    private void writeRollover(int rolloverCounter) {
        RtpUtils.writeInt(rolloverBuffer, 0, rolloverCounter);
    }

    private SrtpErrorStatus protectCryptex(SrtpPacket packet) {
        var buffer = packet.buffer();
        var offset = packet.offset();
        var length = packet.length();
        if (length < RtpUtils.FIXED_HEADER_LENGTH) {
            return SrtpErrorStatus.INVALID_PACKET;
        }
        var csrcLength = 4 * RtpUtils.csrcCount(buffer, offset);
        var hasExtension = RtpUtils.hasExtension(buffer, offset);
        if (length < RtpUtils.FIXED_HEADER_LENGTH + csrcLength) {
            return SrtpErrorStatus.INVALID_PACKET;
        }

        packet.requireTailroom(protectionOverhead());

        // CSRCs but no extension: insert an empty cryptex extension so the encrypted CSRCs are signalled
        if (!hasExtension && csrcLength > 0) {
            var insertAt = offset + RtpUtils.FIXED_HEADER_LENGTH + csrcLength;
            System.arraycopy(buffer, insertAt, buffer, insertAt + 4, offset + length - insertAt);
            RtpUtils.writeShort(buffer, insertAt, RtpUtils.CRYPTEX_ONE_BYTE);
            RtpUtils.writeShort(buffer, insertAt + 2, 0);
            buffer[offset] |= 0x10;
            length += 4;
            packet.growLength(4);
            hasExtension = true;
        }

        var sequenceNumber = RtpUtils.sequenceNumber(buffer, offset);
        var index = guessIndex(sequenceNumber);
        selectInterval(index);

        var region1Offset = offset + RtpUtils.FIXED_HEADER_LENGTH;
        var region1Length = csrcLength;
        int extensionOffset;
        int region2Offset;
        if (hasExtension) {
            extensionOffset = offset + RtpUtils.FIXED_HEADER_LENGTH + csrcLength;
            if (offset + length < extensionOffset + 4) {
                return SrtpErrorStatus.INVALID_PACKET;
            }
            RtpUtils.toCryptexProfile(buffer, extensionOffset);
            region2Offset = extensionOffset + 4;
        } else {
            extensionOffset = -1;
            region2Offset = offset + RtpUtils.FIXED_HEADER_LENGTH;
        }
        var region2Length = offset + length - region2Offset;

        if (policy.encryption() == SrtpPolicy.Encryption.AES_GCM) {
            buildGaloisModeIv(guessedRollover, sequenceNumber);
            if (region1Length == 0) {
                gcmCipher.initEncrypt(iv);
                gcmCipher.updateAssociatedData(buffer, offset, RtpUtils.FIXED_HEADER_LENGTH);
                if (hasExtension) {
                    gcmCipher.updateAssociatedData(buffer, extensionOffset, 4);
                }
                gcmCipher.doFinal(buffer, region2Offset, region2Length, region2Offset);
            } else {
                var total = region1Length + region2Length;
                var scratch = scratch(total + GcmCipher.TAG_LENGTH);
                System.arraycopy(buffer, region1Offset, scratch, 0, region1Length);
                System.arraycopy(buffer, region2Offset, scratch, region1Length, region2Length);
                gcmCipher.initEncrypt(iv);
                gcmCipher.updateAssociatedData(buffer, offset, RtpUtils.FIXED_HEADER_LENGTH);
                gcmCipher.updateAssociatedData(buffer, extensionOffset, 4);
                gcmCipher.doFinal(scratch, 0, total, 0);
                System.arraycopy(scratch, 0, buffer, region1Offset, region1Length);
                System.arraycopy(scratch, region1Length, buffer, region2Offset, region2Length);
                System.arraycopy(scratch, total, buffer, offset + length, GcmCipher.TAG_LENGTH);
            }
            packet.growLength(GcmCipher.TAG_LENGTH);
            update(sequenceNumber, index);
            return SrtpErrorStatus.OK;
        }

        buildCounterModeIv(index);
        ctrCipher.init(iv);
        if (region1Length > 0) {
            ctrCipher.update(buffer, region1Offset, region1Length, region1Offset);
        }
        ctrCipher.doFinal(buffer, region2Offset, region2Length, region2Offset);

        if (hmac != null) {
            var authenticatedLength = packet.length();
            writeRollover(guessedRollover);
            hmac.computeTag(buffer, offset, authenticatedLength, rolloverBuffer, buffer,
                    offset + authenticatedLength);
            packet.growLength(tagLength);
        }
        update(sequenceNumber, index);
        return SrtpErrorStatus.OK;
    }

    private SrtpErrorStatus unprotectCryptex(SrtpPacket packet) {
        var buffer = packet.buffer();
        var offset = packet.offset();
        var length = packet.length();
        if (length < RtpUtils.FIXED_HEADER_LENGTH) {
            return SrtpErrorStatus.INVALID_PACKET;
        }
        var csrcLength = 4 * RtpUtils.csrcCount(buffer, offset);
        var hasExtension = RtpUtils.hasExtension(buffer, offset);

        var sequenceNumber = RtpUtils.sequenceNumber(buffer, offset);
        var index = guessIndex(sequenceNumber);
        selectInterval(index);
        if (policy.receiveReplayProtection()) {
            var replay = checkReplay(index);
            if (replay != SrtpErrorStatus.OK) {
                return replay;
            }
        }

        var region1Offset = offset + RtpUtils.FIXED_HEADER_LENGTH;
        var region1Length = csrcLength;
        int extensionOffset;
        int region2Offset;
        if (hasExtension) {
            extensionOffset = offset + RtpUtils.FIXED_HEADER_LENGTH + csrcLength;
            if (offset + length < extensionOffset + 4) {
                return SrtpErrorStatus.INVALID_PACKET;
            }
            region2Offset = extensionOffset + 4;
        } else {
            extensionOffset = -1;
            region2Offset = offset + RtpUtils.FIXED_HEADER_LENGTH;
        }

        if (policy.encryption() == SrtpPolicy.Encryption.AES_GCM) {
            var region2Length = offset + length - GcmCipher.TAG_LENGTH - region2Offset;
            if (region2Length < 0) {
                return SrtpErrorStatus.INVALID_PACKET;
            }
            buildGaloisModeIv(guessedRollover, sequenceNumber);
            if (region1Length == 0) {
                gcmCipher.initDecrypt(iv);
                gcmCipher.updateAssociatedData(buffer, offset, RtpUtils.FIXED_HEADER_LENGTH);
                if (hasExtension) {
                    gcmCipher.updateAssociatedData(buffer, extensionOffset, 4);
                }
                var result = gcmCipher.doFinal(buffer, region2Offset,
                        region2Length + GcmCipher.TAG_LENGTH, region2Offset);
                if (result < 0) {
                    return SrtpErrorStatus.AUTH_FAIL;
                }
            } else {
                var total = region1Length + region2Length;
                var scratch = scratch(total + GcmCipher.TAG_LENGTH);
                System.arraycopy(buffer, region1Offset, scratch, 0, region1Length);
                System.arraycopy(buffer, region2Offset, scratch, region1Length, region2Length);
                System.arraycopy(buffer, offset + length - GcmCipher.TAG_LENGTH, scratch, total,
                        GcmCipher.TAG_LENGTH);
                gcmCipher.initDecrypt(iv);
                gcmCipher.updateAssociatedData(buffer, offset, RtpUtils.FIXED_HEADER_LENGTH);
                gcmCipher.updateAssociatedData(buffer, extensionOffset, 4);
                var result = gcmCipher.doFinal(scratch, 0, total + GcmCipher.TAG_LENGTH, 0);
                if (result < 0) {
                    return SrtpErrorStatus.AUTH_FAIL;
                }
                System.arraycopy(scratch, 0, buffer, region1Offset, region1Length);
                System.arraycopy(scratch, region1Length, buffer, region2Offset, region2Length);
            }
            if (hasExtension) {
                RtpUtils.fromCryptexProfile(buffer, extensionOffset);
            }
            packet.shrinkLength(GcmCipher.TAG_LENGTH);
            update(sequenceNumber, index);
            return SrtpErrorStatus.OK;
        }

        if (offset + length < region2Offset + tagLength) {
            return SrtpErrorStatus.INVALID_PACKET;
        }
        if (hmac != null) {
            var authenticatedLength = length - tagLength;
            writeRollover(guessedRollover);
            hmac.computeTag(buffer, offset, authenticatedLength, rolloverBuffer, computedTag, 0);
            if (!ConstantTime.equals(computedTag, 0, buffer, offset + authenticatedLength, tagLength)) {
                return SrtpErrorStatus.AUTH_FAIL;
            }
            packet.shrinkLength(tagLength);
            length = packet.length();
        }

        var region2Length = offset + length - region2Offset;
        buildCounterModeIv(index);
        ctrCipher.init(iv);
        if (region1Length > 0) {
            ctrCipher.update(buffer, region1Offset, region1Length, region1Offset);
        }
        ctrCipher.doFinal(buffer, region2Offset, region2Length, region2Offset);
        if (hasExtension) {
            RtpUtils.fromCryptexProfile(buffer, extensionOffset);
        }
        update(sequenceNumber, index);
        return SrtpErrorStatus.OK;
    }

    private byte[] scratch(int size) {
        if (cryptexScratch.length < size) {
            cryptexScratch = new byte[size];
        }
        return cryptexScratch;
    }
}
