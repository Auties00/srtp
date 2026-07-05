package com.github.auties00.srtp;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import java.util.Arrays;
import java.util.HexFormat;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.params.provider.Arguments.arguments;

/**
 * Reproduces every cryptex test vector from Appendix A of RFC 9335 (header-extension and CSRC encryption),
 * for AES-CTR and AES-GCM, in both directions.
 */
class SrtpCryptexTest {
    private static final HexFormat HEX = HexFormat.of();
    private static final long SSRC = 0xCAFEBABEL;

    private static final byte[] CTR_KEY = HEX.parseHex("e1f97a0d3e018be0d64fa32c06de4139");
    private static final byte[] CTR_SALT = HEX.parseHex("0ec675ad498afeebb6960b3aabe6");
    private static final SrtpPolicy CTR_POLICY =
            SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80.policy().withCryptex(true);

    private static final byte[] GCM_KEY = HEX.parseHex("000102030405060708090a0b0c0d0e0f");
    private static final byte[] GCM_SALT = HEX.parseHex("a0a1a2a3a4a5a6a7a8a9aaab");
    private static final SrtpPolicy GCM_POLICY =
            SrtpCryptoSuite.AEAD_AES_128_GCM.policy().withCryptex(true);

    static Stream<Arguments> vectors() {
        return Stream.of(
                arguments("ctr-1byte", false,
                        "900f1235decafbadcafebabebede000151000200abababababababababababababababab",
                        "900f1235decafbadcafebabec0de0001eb92365251c3e036f8de27e9c27ee3e0b4651d9fbc4218a70244522f34a5"),
                arguments("ctr-1byte-csrc", false,
                        "920f1238decafbadcafebabe0001e2400000b26ebede000151000200abababababababababababababababab",
                        "920f1238decafbadcafebabe8bb6e12b5cff16ddc0de000192838c8c09e58393e1de3a9a74734d6745671338c3acf11da2df8423bee0"),
                arguments("ctr-2byte-csrc", false,
                        "920f1239decafbadcafebabe0001e2400000b26e1000000105020002abababababababababababababababab",
                        "920f1239decafbadcafebabef70e513eb90b9b25c2de0001bbed4848faa644665f3d7f34125914e9f4d0ae923c6f479b95a0f7b53133"),
                arguments("ctr-empty-csrc", false,
                        "920f123adecafbadcafebabe0001e2400000b26ebede0000abababababababababababababababab",
                        "920f123adecafbadcafebabe7130b6abfe2ab0e3c0de0000e3d9f64b25c9e74cb4cf8e43fb92e3781c2c0ceab6b3a499a14c"),
                arguments("gcm-1byte", true,
                        "900f1235decafbadcafebabebede000151000200abababababababababababababababab",
                        "900f1235decafbadcafebabec0de000139972dc9572c4d99e8fc355de743fb2e94f9d8ff54e72f4193bbc5c74ffab0fa9fa0fbeb"),
                arguments("gcm-2byte", true,
                        "900f1236decafbadcafebabe1000000105020002abababababababababababababababab",
                        "900f1236decafbadcafebabec2de0001bb75a4c545cd1f413bdb7daa2b1e3263de313667c963249081b35a65f5cb6c88b394235f"),
                arguments("gcm-1byte-csrc", true,
                        "920f1238decafbadcafebabe0001e2400000b26ebede000151000200abababababababababababababababab",
                        "920f1238decafbadcafebabe63bbccc4a7f695c4c0de00018ad7c71fac70a80c92866b4c6ba98546ef913586e95ffaaffe956885bb0647a8bc094ac8"),
                arguments("gcm-2byte-csrc", true,
                        "920f1239decafbadcafebabe0001e2400000b26e1000000105020002abababababababababababababababab",
                        "920f1239decafbadcafebabe3680524f8d312b00c2de0001c78d120038422bc111a7187a18246f980c059cc6bc9df8b626394eca344e4b05d80fea83"),
                arguments("gcm-empty-1byte-csrc", true,
                        "920f123adecafbadcafebabe0001e2400000b26ebede0000abababababababababababababababab",
                        "920f123adecafbadcafebabe15b6bb4337906fffc0de0000b7b964537a2b03ab7ba5389ce93317126b5d974df30c6884dcb651c5e120c1da"),
                arguments("gcm-empty-2byte-csrc", true,
                        "920f123bdecafbadcafebabe0001e2400000b26e10000000abababababababababababababababab",
                        "920f123bdecafbadcafebabedcb38c9e48bf95f4c2de000061ee432cf920317076613258d3ce4236c06ac429681ad08413512dc98b5207d8")
        );
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("vectors")
    void protect(String name, boolean gcm, String plainHex, String cipherHex) {
        var key = gcm ? GCM_KEY : CTR_KEY;
        var salt = gcm ? GCM_SALT : CTR_SALT;
        var policy = gcm ? GCM_POLICY : CTR_POLICY;
        try (var factory = new SrtpContextFactory(key, salt, policy, policy)) {
            var context = factory.newRtpContext(SSRC);
            var plain = HEX.parseHex(plainHex);
            var backing = Arrays.copyOf(plain, plain.length + context.protectionOverhead());
            var packet = new SrtpPacket(backing, 0, plain.length);
            assertEquals(SrtpErrorStatus.OK, context.protect(packet));
            assertArrayEquals(HEX.parseHex(cipherHex), packet.toByteArray());
        }
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("vectors")
    void unprotect(String name, boolean gcm, String plainHex, String cipherHex) {
        var key = gcm ? GCM_KEY : CTR_KEY;
        var salt = gcm ? GCM_SALT : CTR_SALT;
        var policy = gcm ? GCM_POLICY : CTR_POLICY;
        try (var factory = new SrtpContextFactory(key, salt, policy, policy)) {
            var context = factory.newRtpContext(SSRC);
            var packet = new SrtpPacket(HEX.parseHex(cipherHex));
            assertEquals(SrtpErrorStatus.OK, context.unprotect(packet));
            assertArrayEquals(HEX.parseHex(plainHex), packet.toByteArray());
        }
    }
}
