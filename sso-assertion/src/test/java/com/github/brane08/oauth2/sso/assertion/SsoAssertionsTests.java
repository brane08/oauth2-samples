package com.github.brane08.oauth2.sso.assertion;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Base64;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

class SsoAssertionsTests {

    static final String SECRET = "0123456789abcdef0123456789abcdef";
    private static final Instant NOW = Instant.parse("2026-01-01T10:00:00Z");

    private static SsoAssertionProperties props(String secret, String issuer, String audience, Duration ttl) {
        return new SsoAssertionProperties(secret, issuer, audience, ttl);
    }

    private static SsoAssertions at(Instant instant) {
        return at(instant, props(SECRET, "sso-gateway", "oauth2-server", Duration.ofMinutes(5)));
    }

    private static SsoAssertions at(Instant instant, SsoAssertionProperties properties) {
        return new SsoAssertions(properties, Clock.fixed(instant, ZoneOffset.UTC));
    }

    @Test
    void issuedAssertionVerifiesToTheUsername() {
        SsoAssertions assertions = at(NOW);
        String token = assertions.issue("user1");

        assertThat(token.split("\\.")).hasSize(3);
        assertThat(payload(token)).contains("\"sub\":\"user1\"", "\"iss\":\"sso-gateway\"", "\"aud\":\"oauth2-server\"",
                "\"exp\":" + NOW.plusSeconds(300).getEpochSecond(), "\"jti\":");
        assertThat(header(token)).contains("\"alg\":\"HS256\"");
        assertThat(assertions.verify(token)).isEqualTo("user1");
        assertThat(assertions.ttl()).isEqualTo(Duration.ofMinutes(5));
        assertThat(new SsoAssertions(props(SECRET, "sso-gateway", "oauth2-server", Duration.ofMinutes(5))).issue("u"))
                .isNotEqualTo(assertions.issue("u"));
    }

    @Test
    void plainUsernamesBlankAndGarbageAreRejected() {
        SsoAssertions assertions = at(NOW);

        assertThat(assertions.verify("user1")).isNull();
        assertThat(assertions.verify("")).isNull();
        assertThat(assertions.verify(null)).isNull();
        assertThat(assertions.verify("a.b.c")).isNull();
    }

    @Test
    void anotherSecretOrATamperedPayloadIsRejected() {
        String foreign = at(NOW, props("another-secret-another-secret-xx", "sso-gateway", "oauth2-server",
                Duration.ofMinutes(5))).issue("user1");
        String token = at(NOW).issue("user1");
        String[] parts = token.split("\\.");
        String tampered = parts[0] + "." + b64(payload(token).replace("user1", "admin")) + "." + parts[2];
        String unsigned = b64("{\"alg\":\"none\"}") + "." + parts[1] + ".";

        SsoAssertions assertions = at(NOW);
        assertThat(assertions.verify(foreign)).isNull();
        assertThat(assertions.verify(tampered)).isNull();
        assertThat(assertions.verify(unsigned)).isNull();
    }

    @Test
    void expiredAssertionIsRejectedAfterTheClockSkew() {
        String token = at(NOW).issue("user1");

        assertThat(at(NOW.plusSeconds(300 + 29)).verify(token)).isEqualTo("user1");
        assertThat(at(NOW.plusSeconds(300 + 31)).verify(token)).isNull();
    }

    @Test
    void wrongIssuerOrAudienceIsRejected() {
        Duration ttl = Duration.ofMinutes(5);
        String otherIssuer = at(NOW, props(SECRET, "someone-else", "oauth2-server", ttl)).issue("user1");
        String otherAudience = at(NOW, props(SECRET, "sso-gateway", "another-service", ttl)).issue("user1");

        assertThat(at(NOW).verify(otherIssuer)).isNull();
        assertThat(at(NOW).verify(otherAudience)).isNull();
    }

    @Test
    void assertionWithoutExpiryOrSubjectIsRejected() throws Exception {
        assertThat(at(NOW).verify(sign("{\"iss\":\"sso-gateway\",\"aud\":\"oauth2-server\",\"sub\":\"user1\"}"))).isNull();
        long exp = NOW.plusSeconds(60).getEpochSecond();
        assertThat(at(NOW).verify(sign("{\"iss\":\"sso-gateway\",\"aud\":\"oauth2-server\",\"exp\":" + exp + "}"))).isNull();
        assertThat(at(NOW).verify(sign("{\"iss\":\"sso-gateway\",\"aud\":\"oauth2-server\",\"sub\":\" \",\"exp\":" + exp + "}"))).isNull();
        assertThat(at(NOW).verify(sign("{\"iss\":\"sso-gateway\",\"sub\":\"user1\",\"exp\":" + exp + "}"))).isNull();
        assertThat(at(NOW).verify(sign("{\"iss\":\"sso-gateway\",\"aud\":\"oauth2-server\",\"sub\":\"user1\",\"exp\":" + exp + "}")))
                .isEqualTo("user1");
    }

    @Test
    void freshOnlyForTheSameUserWithHalfItsLifetimeLeft() {
        String token = at(NOW).issue("user1");

        assertThat(at(NOW).isFreshFor(token, "user1")).isTrue();
        assertThat(at(NOW.plusSeconds(150)).isFreshFor(token, "user1")).isTrue();
        assertThat(at(NOW.plusSeconds(151)).isFreshFor(token, "user1")).isFalse();
        assertThat(at(NOW).isFreshFor(token, "user2")).isFalse();
        assertThat(at(NOW).isFreshFor("user1", "user1")).isFalse();
    }

    @Test
    void shortSecretsAndNonPositiveTtlsAreRefused() {
        Duration ttl = Duration.ofMinutes(5);
        assertThatIllegalArgumentException().isThrownBy(() -> at(NOW, props(null, "i", "a", ttl)))
                .withMessageContaining("SSO_ASSERTION_SECRET");
        assertThatIllegalArgumentException().isThrownBy(() -> at(NOW, props("too-short", "i", "a", ttl)));
        assertThatIllegalArgumentException().isThrownBy(() -> at(NOW, props(SECRET, "i", "a", Duration.ZERO)));
        assertThatIllegalArgumentException().isThrownBy(() -> at(NOW, props(SECRET, "i", "a", Duration.ofSeconds(-1))));
    }

    /** HS256 over a hand-written payload, as another party holding the secret could produce. */
    static String sign(String payloadJson) throws Exception {
        String signingInput = b64("{\"alg\":\"HS256\"}") + "." + b64(payloadJson);
        javax.crypto.Mac mac = javax.crypto.Mac.getInstance("HmacSHA256");
        mac.init(new javax.crypto.spec.SecretKeySpec(SECRET.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
        return signingInput + "." + Base64.getUrlEncoder().withoutPadding()
                .encodeToString(mac.doFinal(signingInput.getBytes(StandardCharsets.US_ASCII)));
    }

    private static String b64(String json) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(json.getBytes(StandardCharsets.UTF_8));
    }

    private static String header(String token) {
        return new String(Base64.getUrlDecoder().decode(token.split("\\.")[0]), StandardCharsets.UTF_8);
    }

    private static String payload(String token) {
        return new String(Base64.getUrlDecoder().decode(token.split("\\.")[1]), StandardCharsets.UTF_8);
    }
}
