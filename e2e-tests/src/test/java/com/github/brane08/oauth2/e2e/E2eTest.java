package com.github.brane08.oauth2.e2e;

import org.junit.jupiter.api.extension.ExtendWith;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.spec.PKCS8EncodedKeySpec;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.UUID;

/** Base for e2e tests: the compose stack is up before any test of a subclass runs. */
@ExtendWith(ComposeStack.class)
abstract class E2eTest {

    static final JsonMapper JSON = JsonMapper.builder().build();

    static JsonNode json(String body) {
        return JSON.readTree(body);
    }

    /** Claims of a JWT, without verifying it (the resource servers do that). */
    static JsonNode jwtClaims(String jwt) {
        String payload = jwt.split("\\.")[1];
        return json(new String(Base64.getUrlDecoder().decode(payload), StandardCharsets.UTF_8));
    }

    /** A GATEWAY_SSO assertion as the gateway signs it: RS256 with certs/sso-assertion.key, 60s, unique jti. */
    static String ssoAssertion(String user) {
        return ssoAssertion(user, gatewayKey(), Instant.now().plusSeconds(60));
    }

    static String ssoAssertion(String user, PrivateKey key, Instant expiresAt) {
        var claims = JSON.createObjectNode()
                .put("iss", "sso-gateway").put("aud", "oauth2-server").put("sub", user)
                .put("iat", Instant.now().getEpochSecond()).put("exp", expiresAt.getEpochSecond())
                .put("jti", UUID.randomUUID().toString());
        Base64.Encoder b64 = Base64.getUrlEncoder().withoutPadding();
        String signingInput = b64.encodeToString("{\"alg\":\"RS256\"}".getBytes(StandardCharsets.UTF_8))
                + "." + b64.encodeToString(JSON.writeValueAsBytes(claims));
        try {
            Signature signature = Signature.getInstance("SHA256withRSA");
            signature.initSign(key);
            signature.update(signingInput.getBytes(StandardCharsets.US_ASCII));
            return signingInput + "." + b64.encodeToString(signature.sign());
        } catch (GeneralSecurityException ex) {
            throw new IllegalStateException(ex);
        }
    }

    /** The stack's assertion signing key, as the gateway container reads it. */
    static PrivateKey gatewayKey() {
        try {
            String pem = Files.readString(ComposeStack.ROOT.resolve("certs/sso-assertion.key"));
            String body = pem.replaceAll("-----(BEGIN|END) PRIVATE KEY-----", "");
            return KeyFactory.getInstance("RSA").generatePrivate(
                    new PKCS8EncodedKeySpec(Base64.getMimeDecoder().decode(body)));
        } catch (IOException | GeneralSecurityException ex) {
            throw new IllegalStateException("certs/sso-assertion.key: " + ex.getMessage(), ex);
        }
    }

    /** A key the stack has never seen, as an attacker would have. */
    static PrivateKey foreignKey() {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
            generator.initialize(2048);
            return generator.generateKeyPair().getPrivate();
        } catch (GeneralSecurityException ex) {
            throw new IllegalStateException(ex);
        }
    }

    /** The sub of the GATEWAY_SSO assertion among Set-Cookie headers (null if none is set). */
    static String gatewayAssertionSubject(List<String> setCookies) {
        return setCookies.stream()
                .filter(c -> c.startsWith("GATEWAY_SSO="))
                .map(c -> c.substring("GATEWAY_SSO=".length(), c.indexOf(';')))
                .map(jwt -> jwtClaims(jwt).get("sub").asString())
                .findFirst().orElse(null);
    }

    static String basicAuth(String user, String password) {
        return "Basic " + Base64.getEncoder().encodeToString((user + ":" + password).getBytes(StandardCharsets.UTF_8));
    }
}
