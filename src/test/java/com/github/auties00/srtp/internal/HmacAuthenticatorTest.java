package com.github.auties00.srtp.internal;

import com.github.auties00.srtp.internal.HmacAuthenticator.Engine;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.MethodSource;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.io.IOException;
import java.lang.management.ManagementFactory;
import java.lang.reflect.Modifier;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.Random;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * Verifies both SHA-1 engines of the allocation-free HMAC-SHA1 against the test cases of RFC 2202 and against the
 * JDK's {@link Mac} for random keys, lengths and truncations, with and without the appended rollover counter, and
 * the choice of the default engine.
 */
class HmacAuthenticatorTest {
    private static final HexFormat HEX = HexFormat.of();

    static Stream<Object[]> rfc2202() {
        var cases = Stream.of(
                new Object[]{HEX.parseHex("0b".repeat(20)), "Hi There".getBytes(StandardCharsets.US_ASCII),
                        "b617318655057264e28bc0b6fb378c8ef146be00"},
                new Object[]{"Jefe".getBytes(StandardCharsets.US_ASCII),
                        "what do ya want for nothing?".getBytes(StandardCharsets.US_ASCII),
                        "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79"},
                new Object[]{HEX.parseHex("aa".repeat(20)), HEX.parseHex("dd".repeat(50)),
                        "125d7342b9ac11cd91a39af48aa17b4f63f175d3"},
                new Object[]{HEX.parseHex("0102030405060708090a0b0c0d0e0f10111213141516171819"),
                        HEX.parseHex("cd".repeat(50)), "4c9007f4026250c6bc8414f9bf50c86c2d7235da"},
                new Object[]{HEX.parseHex("aa".repeat(80)),
                        "Test Using Larger Than Block-Size Key - Hash Key First".getBytes(StandardCharsets.US_ASCII),
                        "aa4ae5e15272d00e95705637ce8a3b55ed402112"},
                new Object[]{HEX.parseHex("aa".repeat(80)),
                        "Test Using Larger Than Block-Size Key and Larger Than One Block-Size Data"
                                .getBytes(StandardCharsets.US_ASCII),
                        "e8e99d0f45237d786d6bbaa7965c7808bbff1a91"}).toList();
        return Stream.of(Engine.values())
                .flatMap(engine -> cases.stream().map(test -> new Object[]{engine, test[0], test[1], test[2]}));
    }

    @ParameterizedTest
    @MethodSource("rfc2202")
    @DisplayName("matches the RFC 2202 HMAC-SHA1 test cases")
    void rfc2202(Engine engine, byte[] key, byte[] data, String expected) {
        var hmac = new HmacAuthenticator(key, 20, engine);
        assertEquals(engine, hmac.engine());
        var output = new byte[24];
        // twice, to prove the instance resets between packets
        for (var round = 0; round < 2; round++) {
            hmac.computeTag(data, 0, data.length, null, output, 2);
            assertArrayEquals(HEX.parseHex(expected), Arrays.copyOfRange(output, 2, 22));
        }
    }

    @ParameterizedTest
    @MethodSource("seeds")
    @DisplayName("agrees with the JDK's HmacSHA1 for random keys, data, offsets and truncations")
    void matchesJdk(Engine engine, long seed) throws Exception {
        var random = new Random(seed);
        var key = new byte[1 + random.nextInt(100)];
        random.nextBytes(key);
        var tagLength = 1 + random.nextInt(20);
        var hmac = new HmacAuthenticator(key, tagLength, engine);
        var mac = Mac.getInstance("HmacSHA1");
        mac.init(new SecretKeySpec(key, "HmacSHA1"));
        for (var packet = 0; packet < 20; packet++) {
            var data = new byte[random.nextInt(1500)];
            random.nextBytes(data);
            var offset = data.length == 0 ? 0 : random.nextInt(data.length);
            var length = data.length - offset;
            var rollover = random.nextBoolean() ? new byte[]{1, 2, 3, (byte) packet} : null;
            assertTag(mac, hmac, data, offset, length, rollover, tagLength);
        }
    }

    static Stream<Object[]> seeds() {
        return Stream.of(Engine.values())
                .flatMap(engine -> Stream.iterate(1L, seed -> seed + 1).limit(25)
                        .map(seed -> new Object[]{engine, seed}));
    }

    // every length from empty to past two blocks, so the rollover counter and the padding fall at every position of
    // the final block, the cases that spill the padding or the counter into an extra block included
    @ParameterizedTest
    @EnumSource(Engine.class)
    @DisplayName("agrees with the JDK's HmacSHA1 at every length across the block boundaries")
    void everyLength(Engine engine) throws Exception {
        var random = new Random(7);
        var key = new byte[20];
        random.nextBytes(key);
        var hmac = new HmacAuthenticator(key, 20, engine);
        var mac = Mac.getInstance("HmacSHA1");
        mac.init(new SecretKeySpec(key, "HmacSHA1"));
        var data = new byte[3 + 2 * 64 + 9];
        random.nextBytes(data);
        for (var length = 0; length <= data.length - 3; length++) {
            assertTag(mac, hmac, data, 3, length, null, 20);
            assertTag(mac, hmac, data, 3, length, new byte[]{9, 8, 7, (byte) length}, 20);
        }
    }

    @Test
    @DisplayName("the built-in engine computes a tag without allocating")
    void builtinAllocatesNothing() {
        var bean = ManagementFactory.getThreadMXBean();
        assumeTrue(bean instanceof com.sun.management.ThreadMXBean sun && sun.isThreadAllocatedMemorySupported());
        var allocation = (com.sun.management.ThreadMXBean) bean;
        allocation.setThreadAllocatedMemoryEnabled(true);
        var hmac = new HmacAuthenticator(new byte[20], 10, Engine.BUILTIN);
        var data = new byte[1200];
        var rollover = new byte[4];
        var output = new byte[10];
        var rounds = 100_000;
        long before = 0;
        for (var round = 0; round < 2 * rounds; round++) {
            if (round == rounds) {
                before = allocation.getCurrentThreadAllocatedBytes();
            }
            data[0] = (byte) round;
            hmac.computeTag(data, 0, data.length, rollover, output, 0);
        }
        var perTag = (allocation.getCurrentThreadAllocatedBytes() - before) / (double) rounds;
        assertTrue(perTag < 1, perTag + " bytes per tag");
    }

    @ParameterizedTest
    @EnumSource(Engine.class)
    @DisplayName("a destroyed authenticator holds no key-derived state")
    void destroy(Engine engine) throws Exception {
        var hmac = new HmacAuthenticator(HEX.parseHex("0b".repeat(20)), 20, engine);
        var data = "Hi There".getBytes(StandardCharsets.US_ASCII);
        hmac.computeTag(data, 0, data.length, null, new byte[20], 0);
        hmac.destroy();
        for (var field : HmacAuthenticator.class.getDeclaredFields()) {
            if (Modifier.isStatic(field.getModifiers())) {
                continue;
            }
            field.setAccessible(true);
            switch (field.get(hmac)) {
                case byte[] bytes -> assertTrue(isZero(bytes), field.getName());
                case int[] ints -> assertTrue(Arrays.stream(ints).allMatch(value -> value == 0), field.getName());
                case null, default -> {
                }
            }
        }
    }

    private static boolean isZero(byte[] bytes) {
        for (var value : bytes) {
            if (value != 0) {
                return false;
            }
        }
        return true;
    }

    private static void assertTag(Mac mac, HmacAuthenticator hmac, byte[] data, int offset, int length,
                                  byte[] rollover, int tagLength) {
        mac.update(data, offset, length);
        if (rollover != null) {
            mac.update(rollover);
        }
        var expected = Arrays.copyOf(mac.doFinal(), tagLength);
        var output = new byte[tagLength + 2];
        hmac.computeTag(data, offset, length, rollover, output, 1);
        assertArrayEquals(expected, Arrays.copyOfRange(output, 1, 1 + tagLength),
                "length " + length + (rollover != null ? " with rollover" : ""));
    }

    @Nested
    @DisplayName("the default engine")
    class DefaultEngine {
        private static final String SKYLAKE = """
                processor\t: 0
                vendor_id\t: GenuineIntel
                model name\t: Intel(R) Core(TM) i7-9700K CPU @ 3.60GHz
                flags\t\t: fpu vme de pse tsc msr pae sse sse2 ssse3 sse4_1 sse4_2 aes avx avx2 bmi2 adx
                """;

        private static final String ZEN = """
                processor\t: 0
                vendor_id\t: AuthenticAMD
                flags\t\t: fpu vme sse sse2 ssse3 sse4_1 sse4_2 aes avx avx2 bmi2 sha_ni
                """;

        private static final String CORTEX_A53 = """
                processor\t: 0
                Features\t: fp asimd evtstrm aes pmull sha1 sha2 crc32 cpuid
                """;

        private static final String CORTEX_A7 = """
                processor\t: 0
                Features\t: half thumb fastmult vfp edsp neon vfpv3 tls vfpv4 idiva idivt
                """;

        @TempDir
        Path directory;

        private Path cpuInfo(String text) throws IOException {
            return Files.writeString(directory.resolve("cpuinfo"), text, StandardCharsets.US_ASCII);
        }

        @Test
        @DisplayName("is built in on Linux x86 without the SHA extensions")
        void x86WithoutSha() throws IOException {
            assertEquals(Engine.BUILTIN, Engine.select(null, "Linux", "amd64", cpuInfo(SKYLAKE)));
        }

        @Test
        @DisplayName("is the JDK's on Linux x86 with the SHA extensions")
        void x86WithSha() throws IOException {
            assertEquals(Engine.JDK, Engine.select(null, "Linux", "amd64", cpuInfo(ZEN)));
        }

        @Test
        @DisplayName("follows the ARMv8 sha1 feature on Linux ARM")
        void arm() throws IOException {
            assertEquals(Engine.JDK, Engine.select(null, "Linux", "aarch64", cpuInfo(CORTEX_A53)));
            assertEquals(Engine.BUILTIN, Engine.select(null, "Linux", "aarch64", cpuInfo(CORTEX_A7)));
        }

        @Test
        @DisplayName("is the JDK's where the processor features are unknown")
        void unknown() throws IOException {
            var skylake = cpuInfo(SKYLAKE);
            assertEquals(Engine.JDK, Engine.select(null, "Windows 11", "amd64", skylake));
            assertEquals(Engine.JDK, Engine.select(null, "Mac OS X", "aarch64", skylake));
            assertEquals(Engine.JDK, Engine.select(null, "Linux", "riscv64", skylake));
            assertEquals(Engine.JDK, Engine.select(null, "Linux", "amd64", directory.resolve("missing")));
            assertEquals(Engine.JDK, Engine.select(null, "Linux", "amd64", cpuInfo("processor\t: 0\n")));
        }

        @Test
        @DisplayName("is the one the system property names, and ignores a property naming none")
        void property() throws IOException {
            var zen = cpuInfo(ZEN);
            assertEquals(Engine.BUILTIN, Engine.select("builtin", "Linux", "amd64", zen));
            assertEquals(Engine.BUILTIN, Engine.select(" BUILTIN ", "Windows 11", "amd64", zen));
            assertEquals(Engine.JDK, Engine.select("jdk", "Linux", "amd64", cpuInfo(SKYLAKE)));
            assertEquals(Engine.BUILTIN, Engine.select("fast", "Linux", "amd64", cpuInfo(SKYLAKE)));
        }

        @Test
        @DisplayName("is the one the system property of this run names, and what new authenticators run on")
        void thisRun() {
            var property = System.getProperty(HmacAuthenticator.ENGINE_PROPERTY);
            if (property != null) {
                assertEquals(Engine.valueOf(property.trim().toUpperCase(java.util.Locale.ROOT)),
                        Engine.defaultEngine());
            }
            assertEquals(Engine.defaultEngine(), new HmacAuthenticator(new byte[20], 10).engine());
        }
    }
}
