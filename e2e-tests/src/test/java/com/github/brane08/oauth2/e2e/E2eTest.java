package com.github.brane08.oauth2.e2e;

import org.junit.jupiter.api.extension.ExtendWith;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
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

    /** A GATEWAY_SSO assertion as the gateway signs it: HS256, iss/aud/sub/exp, valid for five minutes. */
    static String ssoAssertion(String user) {
        return ssoAssertion(user, Urls.SSO_ASSERTION_SECRET, Instant.now().plusSeconds(300));
    }

    static String ssoAssertion(String user, String secret, Instant expiresAt) {
        var claims = JSON.createObjectNode()
                .put("iss", "sso-gateway").put("aud", "oauth2-server").put("sub", user)
                .put("iat", Instant.now().getEpochSecond()).put("exp", expiresAt.getEpochSecond())
                .put("jti", UUID.randomUUID().toString());
        Base64.Encoder b64 = Base64.getUrlEncoder().withoutPadding();
        String signingInput = b64.encodeToString("{\"alg\":\"HS256\"}".getBytes(StandardCharsets.UTF_8))
                + "." + b64.encodeToString(JSON.writeValueAsBytes(claims));
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
            return signingInput + "." + b64.encodeToString(mac.doFinal(signingInput.getBytes(StandardCharsets.US_ASCII)));
        } catch (java.security.GeneralSecurityException ex) {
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
