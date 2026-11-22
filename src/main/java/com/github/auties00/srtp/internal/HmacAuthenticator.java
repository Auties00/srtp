package com.github.auties00.srtp.internal;

import com.github.auties00.srtp.SrtpException;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;

/**
 * HMAC-SHA1 (RFC 2104), the message-authentication transform of RFC 3711, truncated to the tag length of the
 * policy.
 *
 * <p>A single instance is reused across packets and allocates nothing per packet. It runs on one of two SHA-1
 * engines, chosen once per instance:
 * <ul>
 *     <li>{@linkplain Engine#BUILTIN Built in}: the {@link Sha1} compression function, with the inner and outer
 *     chaining states saved after the padded keys at construction, so a packet costs the compressions of its own
 *     bytes plus one for the outer hash. The two key blocks the RFC 2104 construction absorbs per message are
 *     absorbed once per key: two of the six compressions of a 160-byte audio packet, two of the 22 of a
 *     1200-byte video packet.</li>
 *     <li>{@linkplain Engine#JDK JDK}: two {@link MessageDigest} instances that absorb the padded keys again for
 *     every packet, since a digest cannot be restarted from a saved state without a clone, which allocates. It
 *     pays the two extra compressions, but HotSpot compiles the JDK's SHA-1 to the processor's SHA instructions
 *     (x86 SHA extensions, ARMv8 SHA1), which are several times faster per block than any Java code.</li>
 * </ul>
 * The default is the built-in engine on a processor known to lack SHA-1 instructions and the JDK engine
 * everywhere else, so the choice never makes a machine slower than the JDK alone; the system property
 * {@value #ENGINE_PROPERTY} set to {@code builtin} or {@code jdk} overrides it (any other value is ignored).
 * Instances are not thread-safe.
 *
 * @spec https://www.rfc-editor.org/rfc/rfc2104 RFC 2104: HMAC: Keyed-Hashing for Message Authentication
 * @spec https://www.rfc-editor.org/rfc/rfc3711 RFC 3711: The Secure Real-time Transport Protocol (SRTP)
 */
public final class HmacAuthenticator {
    /** The system property that selects the SHA-1 engine: {@code builtin} or {@code jdk}. */
    public static final String ENGINE_PROPERTY = "com.github.auties00.srtp.sha1";

    private static final int FULL_TAG_LENGTH = Sha1.DIGEST_LENGTH;
    private static final int BLOCK_LENGTH = Sha1.BLOCK_LENGTH;

    /** The SHA-1 engine an authenticator runs on. */
    public enum Engine {
        /** The built-in compression function, from chaining states saved after the padded keys. */
        BUILTIN,
        /** The JDK's {@code SHA-1} digest, absorbing the padded keys again for every packet. */
        JDK;

        /** The engine an authenticator built without an explicit choice runs on, decided once per process. */
        private static final Engine DEFAULT = select(System.getProperty(ENGINE_PROPERTY),
                System.getProperty("os.name", ""), System.getProperty("os.arch", ""), Path.of("/proc/cpuinfo"));

        /** {@return the engine an authenticator built without an explicit choice runs on} */
        public static Engine defaultEngine() {
            return DEFAULT;
        }

        /**
         * Chooses the default engine.
         *
         * <p>A property naming an engine wins. Otherwise the built-in engine is chosen only where the processor's feature
         * list proves it has no SHA-1 instructions, which today means Linux, whose {@code /proc/cpuinfo} lists the
         * features the kernel found (x86 {@code sha_ni}, ARMv8 {@code sha1}); HotSpot compiles the JDK's SHA-1 to
         * those instructions exactly when they are present. Any other system, an unreadable feature list or an
         * architecture other than x86 and ARMv8 keeps the JDK engine.
         *
         * @param property the value of {@value HmacAuthenticator#ENGINE_PROPERTY}, or {@code null} when unset
         * @param osName   the {@code os.name} system property
         * @param osArch   the {@code os.arch} system property
         * @param cpuInfo  the Linux processor information file
         * @return the default engine
         */
        static Engine select(String property, String osName, String osArch, Path cpuInfo) {
            var requested = property == null ? "" : property.trim().toLowerCase(Locale.ROOT);
            if (requested.equals("builtin")) {
                return BUILTIN;
            }
            if (requested.equals("jdk")) {
                return JDK;
            }
            if (!osName.toLowerCase(Locale.ROOT).startsWith("linux")) {
                return JDK;
            }
            String featuresKey;
            String sha1Feature;
            switch (osArch.toLowerCase(Locale.ROOT)) {
                case "amd64", "x86_64", "x86", "i386", "i686" -> {
                    featuresKey = "flags";
                    sha1Feature = "sha_ni";
                }
                case "aarch64", "arm64" -> {
                    featuresKey = "features";
                    sha1Feature = "sha1";
                }
                default -> {
                    return JDK;
                }
            }
            try (var lines = Files.lines(cpuInfo, StandardCharsets.US_ASCII)) {
                var features = lines.map(line -> line.split(":", 2))
                        .filter(entry -> entry.length == 2
                                && entry[0].trim().toLowerCase(Locale.ROOT).equals(featuresKey))
                        .map(entry -> Set.of(entry[1].trim().split("\\s+")))
                        .findFirst();
                return features.isPresent() && !features.get().contains(sha1Feature) ? BUILTIN : JDK;
            } catch (IOException | UncheckedIOException | SecurityException | IllegalArgumentException e) {
                return JDK;
            }
        }
    }

    private final int tagLength;
    private final byte[] scratch = new byte[FULL_TAG_LENGTH];

    /** The built-in compression function, or {@code null} on the JDK engine. */
    private final Sha1 sha1;
    /** The chaining state after the inner padded key, or {@code null} on the JDK engine. */
    private final int[] innerState;
    /** The chaining state after the outer padded key, or {@code null} on the JDK engine. */
    private final int[] outerState;
    /** The chaining state of the hash in progress, or {@code null} on the JDK engine. */
    private final int[] state;
    /** The final partial block of the hash in progress, or {@code null} on the JDK engine. */
    private final byte[] block;

    /** The inner digest, or {@code null} on the built-in engine. */
    private final MessageDigest inner;
    /** The outer digest, or {@code null} on the built-in engine. */
    private final MessageDigest outer;
    /** The key XOR {@code 0x36}, or {@code null} on the built-in engine. */
    private final byte[] innerPad;
    /** The key XOR {@code 0x5c}, or {@code null} on the built-in engine. */
    private final byte[] outerPad;

    /**
     * Creates an authenticator on the {@linkplain Engine#defaultEngine() default engine}.
     *
     * @param keyBytes  the session authentication key
     * @param tagLength the truncated tag length in bytes, at most 20
     */
    public HmacAuthenticator(byte[] keyBytes, int tagLength) {
        this(keyBytes, tagLength, Engine.defaultEngine());
    }

    /**
     * Creates an authenticator on the given engine.
     *
     * @param keyBytes  the session authentication key
     * @param tagLength the truncated tag length in bytes, at most 20
     * @param engine    the SHA-1 engine
     */
    public HmacAuthenticator(byte[] keyBytes, int tagLength, Engine engine) {
        if (tagLength > FULL_TAG_LENGTH) {
            throw new SrtpException("HMAC-SHA1 tag length cannot exceed " + FULL_TAG_LENGTH + " bytes");
        }
        this.tagLength = tagLength;
        var key = keyBytes.length > BLOCK_LENGTH ? sha1(keyBytes) : keyBytes;
        var ipad = new byte[BLOCK_LENGTH];
        var opad = new byte[BLOCK_LENGTH];
        for (var i = 0; i < BLOCK_LENGTH; i++) {
            var k = i < key.length ? key[i] : 0;
            ipad[i] = (byte) (k ^ 0x36);
            opad[i] = (byte) (k ^ 0x5c);
        }
        if (key != keyBytes) {
            Arrays.fill(key, (byte) 0);
        }
        if (engine == Engine.BUILTIN) {
            this.sha1 = new Sha1();
            this.innerState = new int[5];
            this.outerState = new int[5];
            this.state = new int[5];
            this.block = new byte[BLOCK_LENGTH];
            Sha1.initialize(innerState);
            sha1.compress(innerState, ipad, 0);
            Sha1.initialize(outerState);
            sha1.compress(outerState, opad, 0);
            Arrays.fill(ipad, (byte) 0);
            Arrays.fill(opad, (byte) 0);
            sha1.destroy();
            this.inner = null;
            this.outer = null;
            this.innerPad = null;
            this.outerPad = null;
        } else {
            this.sha1 = null;
            this.innerState = null;
            this.outerState = null;
            this.state = null;
            this.block = null;
            this.inner = newDigest();
            this.outer = newDigest();
            this.innerPad = ipad;
            this.outerPad = opad;
        }
    }

    private static MessageDigest newDigest() {
        try {
            return MessageDigest.getInstance("SHA-1");
        } catch (GeneralSecurityException e) {
            throw new SrtpException("SHA-1 is not available", e);
        }
    }

    private static byte[] sha1(byte[] data) {
        return newDigest().digest(data);
    }

    /** {@return the truncated tag length in bytes} */
    public int tagLength() {
        return tagLength;
    }

    /** {@return the SHA-1 engine this authenticator runs on} */
    public Engine engine() {
        return sha1 != null ? Engine.BUILTIN : Engine.JDK;
    }

    /**
     * Computes the authentication tag over a region, optionally followed by a four-byte rollover counter,
     * and writes the truncated tag into {@code output} at {@code outputOffset}.
     *
     * @param buffer         the data to authenticate
     * @param offset         the index of the first byte to authenticate
     * @param length         the number of bytes to authenticate
     * @param rollover       four bytes of rollover counter to append, or {@code null} for none (SRTCP)
     * @param output         the destination for the tag
     * @param outputOffset   the index at which to write the tag
     */
    public void computeTag(byte[] buffer, int offset, int length, byte[] rollover,
                           byte[] output, int outputOffset) {
        if (sha1 != null) {
            computeBuiltin(buffer, offset, length, rollover);
        } else {
            computeJdk(buffer, offset, length, rollover);
        }
        System.arraycopy(scratch, 0, output, outputOffset, tagLength);
    }

    /** Computes the full tag into {@link #scratch} from the saved chaining states. */
    private void computeBuiltin(byte[] buffer, int offset, int length, byte[] rollover) {
        Objects.checkFromIndexSize(offset, length, buffer.length);
        var totalLength = (long) BLOCK_LENGTH + length + (rollover != null ? 4 : 0);
        System.arraycopy(innerState, 0, state, 0, 5);
        var end = offset + length;
        while (end - offset >= BLOCK_LENGTH) {
            sha1.compress(state, buffer, offset);
            offset += BLOCK_LENGTH;
        }
        var used = end - offset;
        System.arraycopy(buffer, offset, block, 0, used);
        if (rollover != null) {
            for (var i = 0; i < 4; i++) {
                block[used++] = rollover[i];
                if (used == BLOCK_LENGTH) {
                    sha1.compress(state, block, 0);
                    used = 0;
                }
            }
        }
        sha1.finish(state, block, used, totalLength);
        // the outer message is the outer padded key and the 20-byte inner digest, so it ends in one block
        Sha1.write(state, block, 0);
        System.arraycopy(outerState, 0, state, 0, 5);
        sha1.finish(state, block, FULL_TAG_LENGTH, BLOCK_LENGTH + FULL_TAG_LENGTH);
        Sha1.write(state, scratch, 0);
    }

    /** Computes the full tag into {@link #scratch} with the JDK's digests. */
    private void computeJdk(byte[] buffer, int offset, int length, byte[] rollover) {
        try {
            inner.update(innerPad, 0, BLOCK_LENGTH);
            inner.update(buffer, offset, length);
            if (rollover != null) {
                inner.update(rollover, 0, 4);
            }
            inner.digest(scratch, 0, FULL_TAG_LENGTH);
            outer.update(outerPad, 0, BLOCK_LENGTH);
            outer.update(scratch, 0, FULL_TAG_LENGTH);
            outer.digest(scratch, 0, FULL_TAG_LENGTH);
        } catch (GeneralSecurityException e) {
            throw new SrtpException("HMAC-SHA1 computation failed", e);
        }
    }

    /** Overwrites the key-derived state and the scratch tag with zeros. */
    public void destroy() {
        if (sha1 != null) {
            Arrays.fill(innerState, 0);
            Arrays.fill(outerState, 0);
            Arrays.fill(state, 0);
            Arrays.fill(block, (byte) 0);
            sha1.destroy();
        } else {
            Arrays.fill(innerPad, (byte) 0);
            Arrays.fill(outerPad, (byte) 0);
        }
        Arrays.fill(scratch, (byte) 0);
    }
}
