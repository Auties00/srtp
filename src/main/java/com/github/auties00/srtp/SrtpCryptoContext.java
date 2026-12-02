package com.github.auties00.srtp;

import com.github.auties00.srtp.internal.ConstantTime;
import com.github.auties00.srtp.internal.GcmCipher;
import com.github.auties00.srtp.internal.ReplayWindow;
import com.github.auties00.srtp.internal.RtpUtils;
import com.github.auties00.srtp.internal.SessionKeys;
import com.github.auties00.srtp.internal.SrtpKeyDerivation;

import java.util.Arrays;

/**
 * Protects and unprotects the RTP packets of a single synchronization source (RFC 3711, RFC 7714).
 *
 * <p>A context tracks the 48-bit packet index, reconstructing the rollover counter from the 16-bit sequence
 * number on the wire, and guards a receiver against replays with a sliding window of
 * {@link SrtpPolicy#replayWindowSize()} packets. It is obtained from a {@link SrtpContextFactory} and driven by one thread at a time.
 */
public final class SrtpCryptoContext extends BaseSrtpCryptoContext {
    private static final int SEQUENCE_MIDPOINT = 1 << 15;
    private static final long MAX_ROLLOVER = 0xFFFFFFFFL;

    /** The rollover counter of the highest index seen, an unsigned 32-bit value. */
    private long rollover;
    /** The sequence number of the highest index seen; meaningless until {@link #initialized}. */
    private int highestSequence;
    /** Whether a packet has been protected, or authenticated, and so fixed {@link #highestSequence}. */
    private boolean initialized;
    /** The rollover counter estimated for the packet being transformed; may be -1 or 2^32, out of range. */
    private long guessedRollover;
    /** The indices accepted near the highest one, sized by the policy. */
    private final ReplayWindow replayWindow;

    private final byte[] rolloverBuffer = new byte[4];
    private byte[] cryptexScratch = new byte[0];

    SrtpCryptoContext(long ssrc, int rollover, SrtpPolicy policy, SessionKeys keys,
                      byte[] masterKey, byte[] masterSalt, long keyDerivationRate) {
        super(ssrc, policy, keys, masterKey, masterSalt, keyDerivationRate);
        this.rollover = Integer.toUnsignedLong(rollover);
        this.replayWindow = new ReplayWindow(policy.replayWindowSize());
    }

    @Override
    SessionKeys deriveSessionKeys(byte[] masterKey, byte[] masterSalt, SrtpPolicy policy, long interval) {
        return SrtpKeyDerivation.deriveRtp(masterKey, masterSalt, policy, interval);
    }

    @Override
    void resetStream() {
        rollover = 0;
        highestSequence = 0;
        initialized = false;
        guessedRollover = 0;
        replayWindow.clear();
    }

    @Override
    long retiredIndex() {
        return initialized ? localIndex() : -1;
    }

    @Override
    long retiredWindow() {
        return replayWindow.recent(localIndex());
    }

    @Override
    void resumeStream(long index, long window) {
        rollover = index >>> 16;
        highestSequence = (int) (index & 0xFFFF);
        initialized = true;
        replayWindow.resume(index, window);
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

    /**
     * Encrypts and authenticates an RTP packet into another packet, leaving the source unchanged: the destination's
     * live region is replaced by the SRTP packet, which is what {@link #protect(SrtpPacket)} would make of a copy of
     * the source.
     *
     * <p>A sender that keeps its plaintext packets, to serve retransmissions say, protects them this way without
     * copying them first. With AES-CTR and AES-GCM over arrays the cipher reads the source and writes the destination
     * directly; any other case copies the source into the destination and protects it there.
     *
     * @param source      the RTP packet to protect, not modified
     * @param destination where the SRTP packet is written; its backing store must hold the source's length plus
     *                    {@link #protectionOverhead()} bytes from its offset on, and must not overlap the source
     * @return {@link SrtpErrorStatus#OK} on success, or a failure status that tells the caller to drop it
     * @throws IllegalArgumentException if the destination's backing store is too small
     * @since 1.0.1
     */
    public SrtpErrorStatus protect(SrtpPacket source, SrtpPacket destination) {
        if (source == destination) {
            return protect(source);
        }
        var direct = source.hasArray() && destination.hasArray() && source.buffer() != destination.buffer()
                && (policy.encryption() == SrtpPolicy.Encryption.AES_CTR
                || policy.encryption() == SrtpPolicy.Encryption.AES_GCM)
                && !(policy.cryptex() && sendsCryptex(source));
        if (!direct) {
            destination.copyFrom(source);
            return protect(destination);
        }
        var input = source.buffer();
        var inputOffset = source.offset();
        var length = source.length();
        var headerLength = RtpUtils.headerLength(input, inputOffset, length);
        if (headerLength < 0) {
            return SrtpErrorStatus.INVALID_PACKET;
        }
        if (destination.capacity() < length + protectionOverhead()) {
            throw new IllegalArgumentException("SrtpPacket backing store is too small: protection needs "
                    + (length + protectionOverhead()) + " byte(s) but only " + destination.capacity()
                    + " are available");
        }
        var sequenceNumber = RtpUtils.sequenceNumber(input, inputOffset);
        var index = guessIndex(sequenceNumber);
        var admitted = admitOutbound(index);
        if (admitted != SrtpErrorStatus.OK) {
            return admitted;
        }
        selectInterval(index);

        var buffer = destination.buffer();
        var offset = destination.offset();
        destination.setLength(length);
        System.arraycopy(input, inputOffset, buffer, offset, headerLength);
        if (policy.encryption() == SrtpPolicy.Encryption.AES_CTR) {
            buildCounterModeIv(index);
            ctrCipher.process(iv, input, inputOffset + headerLength, length - headerLength, buffer,
                    offset + headerLength);
        } else {
            buildGaloisModeIv((int) guessedRollover, sequenceNumber);
            gcmCipher.initEncrypt(iv);
            gcmCipher.updateAssociatedData(input, inputOffset, headerLength);
            gcmCipher.doFinal(input, inputOffset + headerLength, length - headerLength, buffer,
                    offset + headerLength);
            destination.growLength(GcmCipher.TAG_LENGTH);
        }
        authenticate(destination, sequenceNumber);
        update(sequenceNumber, index);
        return SrtpErrorStatus.OK;
    }

    private SrtpErrorStatus protectArray(SrtpPacket packet) {
        if (policy.cryptex() && sendsCryptex(packet)) {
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
        var admitted = admitOutbound(index);
        if (admitted != SrtpErrorStatus.OK) {
            return admitted;
        }
        selectInterval(index);

        switch (policy.encryption()) {
            case AES_CTR -> {
                buildCounterModeIv(index);
                ctrCipher.process(iv, buffer, offset + headerLength, length - headerLength);
            }
            case AES_F8 -> {
                buildF8Iv(buffer, offset, (int) guessedRollover);
                f8Cipher.process(iv, buffer, offset + headerLength, length - headerLength);
            }
            case AES_GCM -> {
                buildGaloisModeIv((int) guessedRollover, sequenceNumber);
                gcmCipher.initEncrypt(iv);
                gcmCipher.updateAssociatedData(buffer, offset, headerLength);
                gcmCipher.doFinal(buffer, offset + headerLength, length - headerLength, offset + headerLength);
                packet.growLength(GcmCipher.TAG_LENGTH);
            }
            case NULL -> {
                // no confidentiality
            }
        }

        authenticate(packet, sequenceNumber);
        update(sequenceNumber, index);
        return SrtpErrorStatus.OK;
    }

    /** Appends the authentication tag of an encrypted packet, when the policy authenticates separately. */
    private void authenticate(SrtpPacket packet, int sequenceNumber) {
        var buffer = packet.buffer();
        var offset = packet.offset();
        if (hmac != null) {
            var authenticatedLength = packet.length();
            writeRollover((int) guessedRollover);
            hmac.computeTag(buffer, offset, authenticatedLength, rolloverBuffer, buffer,
                    offset + authenticatedLength);
            packet.growLength(tagLength);
        } else if (policy.authentication() == SrtpPolicy.Authentication.AES_GCM) {
            var authenticatedLength = packet.length();
            buildGaloisModeIv((int) guessedRollover, sequenceNumber);
            gcmCipher.initEncrypt(iv);
            gcmCipher.updateAssociatedData(buffer, offset, authenticatedLength);
            gcmCipher.doFinal(buffer, offset + authenticatedLength, 0, offset + authenticatedLength);
            packet.growLength(tagLength);
        }
    }

    /**
     * Authenticates and decrypts an SRTP packet in place, turning it back into an RTP packet. The packet
     * shrinks by the tag length.
     *
     * @param packet the SRTP packet to unprotect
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
        if (policy.cryptex() && receivesCryptex(packet)) {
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
        var admitted = admitInbound(index);
        if (admitted != SrtpErrorStatus.OK) {
            return admitted;
        }
        if (!selectInboundInterval(index)) {
            return SrtpErrorStatus.AUTH_FAIL;
        }

        if (policy.encryption() == SrtpPolicy.Encryption.AES_GCM) {
            var dataLength = length - headerLength;
            if (dataLength < GcmCipher.TAG_LENGTH) {
                return SrtpErrorStatus.INVALID_PACKET;
            }
            buildGaloisModeIv((int) guessedRollover, sequenceNumber);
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
                writeRollover((int) guessedRollover);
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
                buildGaloisModeIv((int) guessedRollover, sequenceNumber);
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
                buildF8Iv(buffer, offset, (int) guessedRollover);
                f8Cipher.process(iv, buffer, offset + headerLength, length - headerLength);
            }
        }

        update(sequenceNumber, index);
        return SrtpErrorStatus.OK;
    }

    /**
     * Estimates the 48-bit index of a packet from its sequence number and the highest index seen (RFC 3711
     * Appendix A), recording the estimated rollover counter in {@link #guessedRollover}. The estimate may name the
     * rollover counter before zero or the one after the last; {@link #admitOutbound} and {@link #admitInbound}
     * turn those into a status before the index is used.
     */
    private long guessIndex(int sequenceNumber) {
        var highest = initialized ? highestSequence : sequenceNumber;
        if (highest < SEQUENCE_MIDPOINT) {
            guessedRollover = sequenceNumber - highest > SEQUENCE_MIDPOINT ? rollover - 1 : rollover;
        } else {
            guessedRollover = highest - SEQUENCE_MIDPOINT > sequenceNumber ? rollover + 1 : rollover;
        }
        return (guessedRollover << 16) | sequenceNumber;
    }

    /**
     * {@return whether an outgoing packet with this index may be protected}: never past the last index, and, when
     * the policy enables send replay protection, never at an index already protected or older than the window
     */
    private SrtpErrorStatus admitOutbound(long index) {
        if (guessedRollover > MAX_ROLLOVER) {
            return SrtpErrorStatus.KEY_EXPIRED;
        }
        if (guessedRollover < 0) {
            return SrtpErrorStatus.REPLAY_OLD;
        }
        return policy.sendReplayProtection() ? checkReplay(index) : SrtpErrorStatus.OK;
    }

    /**
     * {@return whether an incoming packet with this index may be authenticated}: never one whose estimated rollover
     * counter is out of range, and, when the policy enables receive replay protection, never a replay or a packet
     * older than the window
     */
    private SrtpErrorStatus admitInbound(long index) {
        if (guessedRollover < 0 || guessedRollover > MAX_ROLLOVER) {
            return SrtpErrorStatus.REPLAY_OLD;
        }
        return policy.receiveReplayProtection() ? checkReplay(index) : SrtpErrorStatus.OK;
    }

    private long localIndex() {
        return (rollover << 16) | highestSequence;
    }

    private SrtpErrorStatus checkReplay(long guessedIndex) {
        if (!initialized) {
            return SrtpErrorStatus.OK;
        }
        var delta = guessedIndex - localIndex();
        if (delta > 0) {
            return SrtpErrorStatus.OK;
        }
        if (-delta >= replayWindow.size()) {
            return SrtpErrorStatus.REPLAY_OLD;
        }
        if (replayWindow.contains(guessedIndex)) {
            return SrtpErrorStatus.REPLAY_FAIL;
        }
        return SrtpErrorStatus.OK;
    }

    /**
     * Records a packet that was protected or authenticated, committing the key-derivation interval of its keys.
     * Only an index above the highest one seen moves the rollover counter and the highest sequence number, so a late
     * packet from before a wrap cannot pull them back; and the first packet fixes them only once it is authentic, so
     * a forged first packet cannot skew them.
     */
    private void update(int sequenceNumber, long guessedIndex) {
        commitInterval();
        if (!initialized) {
            initialized = true;
            rollover = guessedRollover;
            highestSequence = sequenceNumber;
            replayWindow.clear();
            replayWindow.mark(guessedIndex);
            return;
        }
        var highest = localIndex();
        var delta = guessedIndex - highest;
        if (delta > 0) {
            replayWindow.advance(highest, guessedIndex);
            rollover = guessedRollover;
            highestSequence = sequenceNumber;
        } else if (-delta < replayWindow.size()) {
            replayWindow.mark(guessedIndex);
        }
    }

    /**
     * {@return the rollover counter of the highest index this context has protected or authenticated, an unsigned
     * 32-bit value}
     *
     * <p>Before the first packet it is the rollover counter the context was created with. A session that moves a
     * stream to new keys, or hands it to another context, carries this value over (RFC 3711 section 3.3.1).
     *
     * @since 1.0.1
     */
    public long rolloverCounter() {
        return rollover;
    }

    private void buildCounterModeIv(long index) {
        var salt = this.salt;
        System.arraycopy(salt, 0, iv, 0, salt.length);
        Arrays.fill(iv, Math.min(salt.length, 14), 16, (byte) 0);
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
        var salt = this.salt;
        System.arraycopy(salt, 0, iv, 0, salt.length);
        if (salt.length < 12) {
            Arrays.fill(iv, salt.length, 12, (byte) 0);
        }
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
        var sequenceNumber = RtpUtils.sequenceNumber(buffer, offset);
        var index = guessIndex(sequenceNumber);
        var admitted = admitOutbound(index);
        if (admitted != SrtpErrorStatus.OK) {
            return admitted;
        }
        selectInterval(index);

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
            buildGaloisModeIv((int) guessedRollover, sequenceNumber);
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
                if (hasExtension) {
                    gcmCipher.updateAssociatedData(buffer, extensionOffset, 4);
                }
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

        authenticate(packet, sequenceNumber);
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
        if (length < RtpUtils.FIXED_HEADER_LENGTH + csrcLength) {
            return SrtpErrorStatus.INVALID_PACKET;
        }

        var sequenceNumber = RtpUtils.sequenceNumber(buffer, offset);
        var index = guessIndex(sequenceNumber);
        var admitted = admitInbound(index);
        if (admitted != SrtpErrorStatus.OK) {
            return admitted;
        }
        if (!selectInboundInterval(index)) {
            return SrtpErrorStatus.AUTH_FAIL;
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
            buildGaloisModeIv((int) guessedRollover, sequenceNumber);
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
                if (hasExtension) {
                    gcmCipher.updateAssociatedData(buffer, extensionOffset, 4);
                }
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
            writeRollover((int) guessedRollover);
            hmac.computeTag(buffer, offset, authenticatedLength, rolloverBuffer, computedTag, 0);
            if (!ConstantTime.equals(computedTag, 0, buffer, offset + authenticatedLength, tagLength)) {
                return SrtpErrorStatus.AUTH_FAIL;
            }
            packet.shrinkLength(tagLength);
            length = packet.length();
        } else if (policy.authentication() == SrtpPolicy.Authentication.AES_GCM) {
            var authenticatedLength = length - tagLength;
            buildGaloisModeIv((int) guessedRollover, sequenceNumber);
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

    /**
     * {@return whether an outgoing packet is protected with cryptex}: every packet is, unless its header extension
     * uses a profile other than the two of RFC 8285, which RFC 9335 section 5.1 forbids cryptex to encrypt
     */
    private static boolean sendsCryptex(SrtpPacket packet) {
        var buffer = packet.buffer();
        var offset = packet.offset();
        var extensionOffset = offset + RtpUtils.FIXED_HEADER_LENGTH + 4 * RtpUtils.csrcCount(buffer, offset);
        if (packet.length() < RtpUtils.FIXED_HEADER_LENGTH || !RtpUtils.hasExtension(buffer, offset)
                || extensionOffset + 4 > offset + packet.length()) {
            return true;
        }
        var profile = RtpUtils.readShort(buffer, extensionOffset);
        return profile == RtpUtils.PROFILE_ONE_BYTE || (profile & 0xFFF0) == RtpUtils.PROFILE_TWO_BYTE;
    }

    /**
     * {@return whether an incoming packet was protected with cryptex}: a sender chooses per packet (RFC 9335 section
     * 4), and marks its choice with the extension profile (section 5.2). A packet with CSRCs and no extension, or with
     * an extension whose profile is not a cryptex one, was protected as plain SRTP; a packet with neither is protected
     * the same way either way.
     */
    private static boolean receivesCryptex(SrtpPacket packet) {
        var buffer = packet.buffer();
        var offset = packet.offset();
        if (packet.length() < RtpUtils.FIXED_HEADER_LENGTH) {
            return true;
        }
        var csrcLength = 4 * RtpUtils.csrcCount(buffer, offset);
        if (!RtpUtils.hasExtension(buffer, offset)) {
            return csrcLength == 0;
        }
        var extensionOffset = offset + RtpUtils.FIXED_HEADER_LENGTH + csrcLength;
        if (extensionOffset + 4 > offset + packet.length()) {
            return true;
        }
        var profile = RtpUtils.readShort(buffer, extensionOffset);
        return profile == RtpUtils.CRYPTEX_ONE_BYTE || profile == RtpUtils.CRYPTEX_TWO_BYTE;
    }

    private byte[] scratch(int size) {
        if (cryptexScratch.length < size) {
            cryptexScratch = new byte[size];
        }
        return cryptexScratch;
    }
}
