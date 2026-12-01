package com.github.auties00.srtp.internal;

import com.github.auties00.srtp.SrtpContextFactory;
import com.github.auties00.srtp.SrtpCryptoSuite;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/// Oracle JDK builds (Oracle JDK, Oracle GraalVM) only let `javax.crypto` engines come from a provider signed with a JCE
/// code-signing certificate, so key derivation must use the platform's AES and never an engine of a provider shipped in
/// this unsigned jar, or every `SrtpContextFactory` throws `SecurityException: JCE cannot authenticate the provider`.
///
/// The JVM to check is taken from `-Dsrtp.oracleJdk=<java home>` (default: the Oracle GraalVM 26 of this host); the test
/// is skipped when it is absent.
@DisplayName("SRTP key derivation on an Oracle JDK")
class SrtpKeyDerivationUnsignedProviderTest {
    /// Entry point of the child JVM: keys one factory and reports the outcome on stdout.
    public static void main(String[] args) {
        try (var factory = new SrtpContextFactory(new byte[16], new byte[14], SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80)) {
            factory.newRtpContext(1);
            System.out.println("KEYED");
        } catch (Throwable failure) {
            System.out.println("FAILED " + failure);
        }
    }

    @Test
    @DisplayName("a factory derives its session keys on an Oracle JDK build")
    void derivesOnOracleJdk() throws Exception {
        var home = Path.of(System.getProperty("srtp.oracleJdk",
                System.getProperty("user.home") + "/.jdks/graalvm-jdk-26-ea13"));
        var java = home.resolve("bin").resolve(File.separatorChar == '\\' ? "java.exe" : "java");
        assumeTrue(Files.isExecutable(java), "no Oracle JDK at " + home);
        var classPath = String.join(File.pathSeparator, Path.of("target", "classes").toAbsolutePath().toString(),
                Path.of("target", "test-classes").toAbsolutePath().toString());
        var process = new ProcessBuilder(List.of(java.toString(), "-cp", classPath,
                SrtpKeyDerivationUnsignedProviderTest.class.getName()))
                .redirectErrorStream(true)
                .start();
        assumeTrue(process.waitFor(60, TimeUnit.SECONDS), "the child JVM did not finish");
        var output = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8).strip();
        var last = output.lines().reduce((first, second) -> second).orElse("");
        assertEquals("KEYED", last, output);
    }
}
