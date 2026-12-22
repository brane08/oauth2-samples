package com.github.brane08.oauth2.sso.assertion;

import org.junit.jupiter.api.Test;
import org.springframework.core.io.ByteArrayResource;
import org.springframework.core.io.ClassPathResource;
import org.springframework.core.io.FileSystemResource;
import org.springframework.core.io.Resource;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Base64;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class SsoAssertionsTests {

    private static final Instant NOW = Instant.parse("2026-01-01T10:00:00Z");
    private static final Resource PRIVATE = new ClassPathResource("sso-assertion-test.key");
    private static final Resource PUBLIC = new ClassPathResource("sso-assertion-test.pub");
    private static final RSAPrivateKey PRIVATE_KEY = PemKeys.privateKey(PRIVATE);
    private static final RSAPublicKey PUBLIC_KEY = PemKeys.publicKey(PUBLIC);

    private static Clock at(Instant instant) {
        return Clock.fixed(instant, ZoneOffset.UTC);
    }

    private static SsoAssertionIssuer issuer(Instant now) {
        return new SsoAssertionIssuer(PRIVATE_KEY, "sso-gateway", "oauth2-server", Duration.ofSeconds(60), at(now));
    }

    private static SsoAssertionVerifier verifier(Instant now) {
        return new SsoAssertionVerifier(PUBLIC_KEY, "sso-gateway", "oauth2-server", at(now));
    }

    @Test
    void issuedAssertionIsRs256AndVerifiesOnce() {
        String token = issuer(NOW).issue("user1");

        assertThat(header(token)).contains("\"alg\":\"RS256\"", "\"kid\":");
        assertThat(payload(token)).contains("\"sub\":\"user1\"", "\"iss\":\"sso-gateway\"", "\"aud\":\"oauth2-server\"",
                "\"exp\":" + NOW.plusSeconds(60).getEpochSecond(), "\"jti\":");
        SsoAssertionVerifier verifier = verifier(NOW);
        assertThat(verifier.verifyOnce(token)).isEqualTo("user1");
        assertThat(verifier.verifyOnce(token)).as("replay").isNull();
        assertThat(verifier.verifyOnce(issuer(NOW).issue("user1"))).as("a new assertion").isEqualTo("user1");
        assertThat(issuer(NOW).ttl()).isEqualTo(Duration.ofSeconds(60));
    }

    @Test
    void propertiesConstructorsReadPemKeysAndDefaults() {
        SsoAssertionProperties properties = new SsoAssertionProperties(PRIVATE, PUBLIC, "sso-gateway", "oauth2-server",
                Duration.ofSeconds(60));
        String token = new SsoAssertionIssuer(properties).issue("user1");

        assertThat(new SsoAssertionVerifier(properties).verifyOnce(token)).isEqualTo("user1");
    }

    @Test
    void plainUsernamesBlankAndGarbageAreRejected() {
        SsoAssertionVerifier verifier = verifier(NOW);

        assertThat(verifier.verifyOnce("user1")).isNull();
        assertThat(verifier.verifyOnce("")).isNull();
        assertThat(verifier.verifyOnce(null)).isNull();
        assertThat(verifier.verifyOnce("a.b.c")).isNull();
    }

    @Test
    void anotherKeyTamperingAndAlgSwitchesAreRejected() throws Exception {
        KeyPair other = rsa();
        String foreign = new SsoAssertionIssuer((RSAPrivateKey) other.getPrivate(), "sso-gateway", "oauth2-server",
                Duration.ofSeconds(60), at(NOW)).issue("user1");
        String token = issuer(NOW).issue("user1");
        String[] parts = token.split("\\.");
        String tampered = parts[0] + "." + b64(payload(token).replace("user1", "admin")) + "." + parts[2];
        String unsigned = b64("{\"alg\":\"none\"}") + "." + parts[1] + ".";
        // HS256 "signed" with the public key, the classic RS/HS confusion
        String hmac = hs256(parts[1], PUBLIC_KEY.getEncoded());

        SsoAssertionVerifier verifier = verifier(NOW);
        assertThat(verifier.verifyOnce(foreign)).isNull();
        assertThat(verifier.verifyOnce(tampered)).isNull();
        assertThat(verifier.verifyOnce(unsigned)).isNull();
        assertThat(verifier.verifyOnce(hmac)).isNull();
        assertThat(verifier.verifyOnce(token)).as("the genuine one still works").isEqualTo("user1");
    }

    @Test
    void expiredAssertionIsRejectedAfterTheClockSkew() {
        String a = issuer(NOW).issue("user1");
        String b = issuer(NOW).issue("user1");

        assertThat(verifier(NOW.plusSeconds(60 + 29)).verifyOnce(a)).isEqualTo("user1");
        assertThat(verifier(NOW.plusSeconds(60 + 31)).verifyOnce(b)).isNull();
    }

    @Test
    void wrongIssuerOrAudienceIsRejected() {
        String otherIssuer = new SsoAssertionIssuer(PRIVATE_KEY, "someone-else", "oauth2-server", Duration.ofSeconds(60), at(NOW)).issue("u");
        String otherAudience = new SsoAssertionIssuer(PRIVATE_KEY, "sso-gateway", "another", Duration.ofSeconds(60), at(NOW)).issue("u");

        assertThat(verifier(NOW).verifyOnce(otherIssuer)).isNull();
        assertThat(verifier(NOW).verifyOnce(otherAudience)).isNull();
    }

    @Test
    void assertionWithoutExpirySubjectOrIdIsRejected() throws Exception {
        long exp = NOW.plusSeconds(60).getEpochSecond();
        String base = "\"iss\":\"sso-gateway\",\"aud\":\"oauth2-server\"";
        SsoAssertionVerifier verifier = verifier(NOW);

        assertThat(verifier.verifyOnce(rs256("{" + base + ",\"sub\":\"u\",\"jti\":\"1\"}"))).as("no exp").isNull();
        assertThat(verifier.verifyOnce(rs256("{" + base + ",\"exp\":" + exp + ",\"jti\":\"2\"}"))).as("no sub").isNull();
        assertThat(verifier.verifyOnce(rs256("{" + base + ",\"sub\":\" \",\"exp\":" + exp + ",\"jti\":\"3\"}"))).as("blank sub").isNull();
        assertThat(verifier.verifyOnce(rs256("{" + base + ",\"sub\":\"u\",\"exp\":" + exp + "}"))).as("no jti").isNull();
        assertThat(verifier.verifyOnce(rs256("{\"iss\":\"sso-gateway\",\"sub\":\"u\",\"exp\":" + exp + ",\"jti\":\"4\"}"))).as("no aud").isNull();
        assertThat(verifier.verifyOnce(rs256("{" + base + ",\"sub\":\"u\",\"exp\":" + exp + ",\"jti\":\" \"}"))).as("blank jti").isNull();
        assertThat(verifier.verifyOnce(rs256("{" + base + ",\"sub\":\"u\",\"exp\":" + exp + ",\"jti\":\"5\"}"))).isEqualTo("u");
    }

    @Test
    void usedIdsAreForgottenOnceExpiredAndBounded() throws Exception {
        String token = issuer(NOW).issue("user1");
        SsoAssertionVerifier verifier = verifier(NOW);
        assertThat(verifier.verifyOnce(token)).isEqualTo("user1");
        assertThat(verifier.rememberedIds()).isEqualTo(1);

        // a later verifier call purges ids past exp + skew (same instance, moving clock)
        MutableClock clock = new MutableClock(NOW);
        SsoAssertionVerifier moving = new SsoAssertionVerifier(PUBLIC_KEY, "sso-gateway", "oauth2-server", clock);
        assertThat(moving.verifyOnce(issuer(NOW).issue("a"))).isEqualTo("a");
        clock.now = NOW.plusSeconds(60 + 31);
        assertThat(moving.verifyOnce(issuer(NOW.plusSeconds(60)).issue("b"))).isEqualTo("b");
        assertThat(moving.rememberedIds()).as("the first id was dropped").isEqualTo(1);
    }

    @Test
    void verifierRefusesNewIdsWhenItsMemoryIsFull() throws Exception {
        SsoAssertionVerifier verifier = verifier(NOW);
        var field = SsoAssertionVerifier.class.getDeclaredField("usedIds");
        field.setAccessible(true);
        @SuppressWarnings("unchecked")
        var ids = (java.util.Map<String, Instant>) field.get(verifier);
        for (int i = 0; i < SsoAssertionVerifier.MAX_REMEMBERED; i++) {
            ids.put("id-" + i, NOW.plusSeconds(600));
        }

        assertThat(verifier.verifyOnce(issuer(NOW).issue("user1"))).isNull();
    }

    @Test
    void misconfigurationFailsFast() throws Exception {
        assertThatIllegalArgumentException().isThrownBy(() -> new SsoAssertionIssuer(
                        new SsoAssertionProperties(null, null, "i", "a", Duration.ofSeconds(60))))
                .withMessageContaining("sso.assertion.private-key");
        assertThatIllegalArgumentException().isThrownBy(() -> new SsoAssertionVerifier(
                        new SsoAssertionProperties(null, new FileSystemResource("/nope.pub"), "i", "a", Duration.ofSeconds(60))))
                .withMessageContaining("does not exist");
        assertThatIllegalArgumentException().isThrownBy(() -> issuerWithTtl(Duration.ZERO));
        assertThatIllegalArgumentException().isThrownBy(() -> issuerWithTtl(Duration.ofSeconds(-1)));
        assertThatIllegalArgumentException().isThrownBy(() -> issuerWithTtl(null));
        // a private key without CRT parameters cannot yield its public half
        RSAPrivateKey bare = (RSAPrivateKey) java.security.KeyFactory.getInstance("RSA").generatePrivate(
                new java.security.spec.RSAPrivateKeySpec(PRIVATE_KEY.getModulus(), PRIVATE_KEY.getPrivateExponent()));
        assertThatIllegalArgumentException().isThrownBy(() -> new SsoAssertionIssuer(bare, "i", "a", Duration.ofSeconds(1), at(NOW)));
    }

    @Test
    void pemParsingRejectsWrongTypesAndUnreadableFiles() {
        assertThatIllegalArgumentException().isThrownBy(() -> PemKeys.privateKey(PUBLIC)).withMessageContaining("PRIVATE KEY");
        assertThatIllegalArgumentException().isThrownBy(() -> PemKeys.publicKey(PRIVATE)).withMessageContaining("PUBLIC KEY");
        assertThatIllegalArgumentException().isThrownBy(() -> PemKeys.publicKey(pem("PUBLIC KEY", "AAAA")));
        assertThatIllegalArgumentException().isThrownBy(() -> PemKeys.privateKey(pem("PRIVATE KEY", "AAAA")));
        assertThatIllegalArgumentException().isThrownBy(() -> PemKeys.publicKey(new ByteArrayResource(
                "-----BEGIN PUBLIC KEY-----\nAAAA\n".getBytes(StandardCharsets.US_ASCII)))).as("no END line");
        assertThatThrownBy(() -> PemKeys.publicKey(new FileSystemResource("/does/not/exist.pub")))
                .isInstanceOf(java.io.UncheckedIOException.class);
    }

    private static void issuerWithTtl(Duration ttl) {
        new SsoAssertionIssuer(PRIVATE_KEY, "i", "a", ttl, at(NOW));
    }

    private static Resource pem(String type, String body) {
        return new ByteArrayResource(("-----BEGIN " + type + "-----\n" + body + "\n-----END " + type + "-----\n")
                .getBytes(StandardCharsets.US_ASCII));
    }

    private static KeyPair rsa() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        return generator.generateKeyPair();
    }

    /** RS256 over a hand-written payload, as a holder of the gateway's private key could produce. */
    private static String rs256(String payloadJson) throws Exception {
        String input = b64("{\"alg\":\"RS256\"}") + "." + b64(payloadJson);
        Signature signature = Signature.getInstance("SHA256withRSA");
        signature.initSign(PRIVATE_KEY);
        signature.update(input.getBytes(StandardCharsets.US_ASCII));
        return input + "." + Base64.getUrlEncoder().withoutPadding().encodeToString(signature.sign());
    }

    private static String hs256(String payloadB64, byte[] key) throws Exception {
        String input = b64("{\"alg\":\"HS256\"}") + "." + payloadB64;
        javax.crypto.Mac mac = javax.crypto.Mac.getInstance("HmacSHA256");
        mac.init(new javax.crypto.spec.SecretKeySpec(key, "HmacSHA256"));
        return input + "." + Base64.getUrlEncoder().withoutPadding().encodeToString(mac.doFinal(input.getBytes(StandardCharsets.US_ASCII)));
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

    private static final class MutableClock extends Clock {
        Instant now;

        MutableClock(Instant now) {
            this.now = now;
        }

        @Override
        public java.time.ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(java.time.ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return now;
        }
    }
}
