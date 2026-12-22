package com.github.brane08.oauth2.sso.assertion;

import org.springframework.core.io.Resource;

import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.interfaces.RSAPrivateCrtKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.RSAPublicKeySpec;
import java.time.Duration;
import java.util.Base64;

/**
 * The {@value #COOKIE_NAME} cookie: an RS256 assertion the gateway signs
 * ({@link SsoAssertionIssuer}) and the auth server accepts once in place of a login
 * ({@link SsoAssertionVerifier}).
 */
public final class SsoAssertions {

    public static final String COOKIE_NAME = "GATEWAY_SSO";

    private SsoAssertions() {
    }

    static Resource requireKey(Resource key, String property) {
        if (key == null || !key.exists()) {
            throw new IllegalArgumentException("sso.assertion." + property + " must point to a PEM file"
                    + (key == null ? "" : ": " + key + " does not exist") + " (certs/generate-assertion-key.sh)");
        }
        return key;
    }

    static void requirePositive(Duration ttl) {
        if (ttl == null || ttl.isNegative() || ttl.isZero()) {
            throw new IllegalArgumentException("sso.assertion.ttl must be positive");
        }
    }

    static RSAPublicKey publicKeyOf(RSAPrivateCrtKey privateKey) {
        try {
            return (RSAPublicKey) KeyFactory.getInstance("RSA").generatePublic(
                    new RSAPublicKeySpec(privateKey.getModulus(), privateKey.getPublicExponent()));
        } catch (GeneralSecurityException ex) {
            throw new IllegalStateException(ex);
        }
    }

    /** A stable key id: base64url SHA-256 of the modulus, shortened. */
    static String keyId(RSAPublicKey key) {
        try {
            byte[] hash = MessageDigest.getInstance("SHA-256").digest(key.getModulus().toByteArray());
            return Base64.getUrlEncoder().withoutPadding().encodeToString(hash).substring(0, 16);
        } catch (GeneralSecurityException ex) {
            throw new IllegalStateException(ex);
        }
    }

}
