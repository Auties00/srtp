package com.github.auties00.srtp.internal;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.Random;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;

/**
 * Verifies the allocation-free HMAC-SHA1 against the test cases of RFC 2202 and against the JDK's {@link Mac} for
 * random keys, lengths and truncations, with and without the appended rollover counter.
 */
class HmacAuthenticatorTest {
    private static final HexFormat HEX = HexFormat.of();

    static Stream<Object[]> rfc2202() {
        return Stream.of(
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
                        "e8e99d0f45237d786d6bbaa7965c7808bbff1a91"});
    }

    @ParameterizedTest
    @MethodSource("rfc2202")
    @DisplayName("matches the RFC 2202 HMAC-SHA1 test cases")
    void rfc2202(byte[] key, byte[] data, String expected) {
        var hmac = new HmacAuthenticator(key, 20);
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
    void matchesJdk(long seed) throws Exception {
        var random = new Random(seed);
        var key = new byte[1 + random.nextInt(100)];
        random.nextBytes(key);
        var tagLength = 1 + random.nextInt(20);
        var hmac = new HmacAuthenticator(key, tagLength);
        var mac = Mac.getInstance("HmacSHA1");
        mac.init(new SecretKeySpec(key, "HmacSHA1"));
        for (var packet = 0; packet < 20; packet++) {
            var data = new byte[random.nextInt(1500)];
            random.nextBytes(data);
            var offset = data.length == 0 ? 0 : random.nextInt(data.length);
            var length = data.length - offset;
            var rollover = random.nextBoolean() ? new byte[]{1, 2, 3, (byte) packet} : null;
            mac.update(data, offset, length);
            if (rollover != null) {
                mac.update(rollover);
            }
            var expected = Arrays.copyOf(mac.doFinal(), tagLength);
            var output = new byte[tagLength];
            hmac.computeTag(data, offset, length, rollover, output, 0);
            assertArrayEquals(expected, output);
        }
    }

    static Stream<Long> seeds() {
        return Stream.iterate(1L, seed -> seed + 1).limit(25);
    }
}
