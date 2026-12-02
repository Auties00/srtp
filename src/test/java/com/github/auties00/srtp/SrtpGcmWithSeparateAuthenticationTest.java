package com.github.auties00.srtp;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import static org.junit.jupiter.api.Assertions.assertThrows;

/// AES-GCM encryption authenticates itself: a separate authentication transform would append a second tag (for GMAC
/// one computed under the encryption's key and nonce, a GCM nonce reuse) that unprotection cannot verify.
@DisplayName("AES-GCM encryption with a separate authentication transform")
class SrtpGcmWithSeparateAuthenticationTest {
    @ParameterizedTest
    @EnumSource(value = SrtpPolicy.Authentication.class, names = {"HMAC_SHA1", "AES_GCM"})
    @DisplayName("is refused at construction")
    void refused(SrtpPolicy.Authentication authentication) {
        assertThrows(IllegalArgumentException.class, () -> new SrtpPolicy(SrtpPolicy.Encryption.AES_GCM, 16,
                authentication, authentication == SrtpPolicy.Authentication.HMAC_SHA1 ? 20 : 0, 16, 12));
    }
}
