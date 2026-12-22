package com.github.brane08.oauth2.sso.assertion;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtException;
import org.springframework.security.oauth2.jwt.JwtIssuerValidator;
import org.springframework.security.oauth2.jwt.JwtTimestampValidator;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.util.StringUtils;

import java.security.interfaces.RSAPublicKey;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Iterator;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Auth-server side: accepts a {@value SsoAssertions#COOKIE_NAME} assertion only if the gateway's
 * key signed it (RS256 pinned), it is for this audience from the expected issuer, it has not
 * expired (30s skew), and its {@code jti} has not been seen before: each assertion logs in once.
 *
 * <p>Used ids are kept in memory until they expire, so the single-use check holds per auth-server
 * instance; several instances behind a load balancer would need a shared store.
 */
public final class SsoAssertionVerifier {

    static final Duration CLOCK_SKEW = Duration.ofSeconds(30);
    /** Upper bound on remembered ids, so a flood of valid assertions cannot exhaust memory. */
    static final int MAX_REMEMBERED = 100_000;
    private static final Logger LOG = LoggerFactory.getLogger(SsoAssertionVerifier.class);

    private final NimbusJwtDecoder decoder;
    private final Clock clock;
    private final Map<String, Instant> usedIds = new ConcurrentHashMap<>();

    public SsoAssertionVerifier(SsoAssertionProperties properties) {
        this(PemKeys.publicKey(SsoAssertions.requireKey(properties.publicKey(), "public-key")),
                properties.issuer(), properties.audience(), Clock.systemUTC());
    }

    public SsoAssertionVerifier(RSAPublicKey publicKey, String issuer, String audience, Clock clock) {
        this.clock = clock;
        this.decoder = NimbusJwtDecoder.withPublicKey(publicKey).signatureAlgorithm(SignatureAlgorithm.RS256).build();
        JwtTimestampValidator timestamps = new JwtTimestampValidator(CLOCK_SKEW);
        timestamps.setClock(clock);
        OAuth2TokenValidator<Jwt> validator = new DelegatingOAuth2TokenValidator<>(
                timestamps, new JwtIssuerValidator(issuer), jwt -> requiredClaims(jwt, audience));
        this.decoder.setJwtValidator(validator);
    }

    /**
     * The username of a valid, unused assertion, which is then spent; {@code null} if it is
     * malformed, forged, expired, not for us, or was presented before.
     */
    public String verifyOnce(String token) {
        if (token == null || token.isBlank()) {
            return null;
        }
        Jwt jwt;
        try {
            jwt = decoder.decode(token);
        } catch (JwtException ex) {
            LOG.debug("Rejected SSO assertion: {}", ex.getMessage());
            return null;
        }
        forgetExpired();
        if (usedIds.size() >= MAX_REMEMBERED) {
            LOG.warn("Rejected SSO assertion: {} unexpired assertions already used", MAX_REMEMBERED);
            return null;
        }
        if (usedIds.putIfAbsent(jwt.getId(), jwt.getExpiresAt().plus(CLOCK_SKEW)) != null) {
            LOG.warn("Rejected replayed SSO assertion {} for {}", jwt.getId(), jwt.getSubject());
            return null;
        }
        return jwt.getSubject();
    }

    /** JwtTimestampValidator accepts a token without exp: an assertion must expire, name a user and be unique. */
    private static OAuth2TokenValidatorResult requiredClaims(Jwt jwt, String audience) {
        boolean valid = jwt.getExpiresAt() != null
                && StringUtils.hasText(jwt.getSubject())
                && StringUtils.hasText(jwt.getId())
                && jwt.getAudience() != null && jwt.getAudience().contains(audience);
        return valid ? OAuth2TokenValidatorResult.success() : OAuth2TokenValidatorResult.failure(
                new OAuth2Error("invalid_token", "SSO assertion needs exp, sub, jti and aud " + audience, null));
    }

    int rememberedIds() {
        return usedIds.size();
    }

    private void forgetExpired() {
        Instant now = clock.instant();
        for (Iterator<Instant> it = usedIds.values().iterator(); it.hasNext(); ) {
            if (it.next().isBefore(now)) {
                it.remove();
            }
        }
    }
}
