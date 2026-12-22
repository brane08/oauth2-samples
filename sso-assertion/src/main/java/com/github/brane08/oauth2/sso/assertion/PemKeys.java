package com.github.brane08.oauth2.sso.assertion;

import org.springframework.core.io.Resource;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;

/** Reads RSA keys from PEM: {@code BEGIN PRIVATE KEY} (PKCS#8) and {@code BEGIN PUBLIC KEY} (X.509). */
public final class PemKeys {

    private PemKeys() {
    }

    public static RSAPrivateKey privateKey(Resource pem) {
        return (RSAPrivateKey) parse(pem, "PRIVATE KEY", true);
    }

    public static RSAPublicKey publicKey(Resource pem) {
        return (RSAPublicKey) parse(pem, "PUBLIC KEY", false);
    }

    private static Object parse(Resource pem, String type, boolean isPrivate) {
        String text;
        try {
            text = pem.getContentAsString(StandardCharsets.US_ASCII);
        } catch (IOException ex) {
            throw new UncheckedIOException("Cannot read SSO assertion key " + pem, ex);
        }
        String begin = "-----BEGIN " + type + "-----";
        String end = "-----END " + type + "-----";
        int from = text.indexOf(begin);
        int to = text.indexOf(end);
        if (from < 0 || to < from) {
            throw new IllegalArgumentException(pem + " is not a PEM \"" + type + "\" (RSA "
                    + (isPrivate ? "PKCS#8" : "X.509 SubjectPublicKeyInfo") + ")");
        }
        byte[] der = Base64.getMimeDecoder().decode(text.substring(from + begin.length(), to));
        try {
            KeyFactory rsa = KeyFactory.getInstance("RSA");
            return isPrivate ? rsa.generatePrivate(new PKCS8EncodedKeySpec(der))
                    : rsa.generatePublic(new X509EncodedKeySpec(der));
        } catch (GeneralSecurityException ex) {
            throw new IllegalArgumentException(pem + " is not an RSA " + type, ex);
        }
    }
}
