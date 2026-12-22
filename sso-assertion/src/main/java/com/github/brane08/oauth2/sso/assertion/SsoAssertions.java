package com.github.brane08.oauth2.sso.assertion;

import com.nimbusds.jose.jwk.source.ImmutableSecret;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.jose.jws.MacAlgorithm;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtClaimNames;
import org.springframework.security.oauth2.jwt.JwtClaimValidator;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.security.oauth2.jwt.JwtException;
import org.springframework.security.oauth2.jwt.JwtIssuerValidator;
import org.springframework.security.oauth2.jwt.JwtTimestampValidator;
import org.springframework.security.oauth2.jwt.JwsHeader;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.oauth2.jwt.NimbusJwtEncoder;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Collection;
import java.util.List;
import java.util.UUID;

/**
 * The {@value #COOKIE_NAME} cookie value: a short-lived HS256 JWT ({@code iss}, {@code aud},
 * {@code sub} = username, {@code iat}, {@code exp}, {@code jti}) the gateway issues for the user the
 * fronting SSO authenticated, and the auth server accepts in place of a login. Without the shared
 * secret a caller cannot mint one, so reaching the auth server directly no longer lets anyone claim
 * an arbitrary user; a captured assertion is only good until it expires.
 */
public final class SsoAssertions {

    public static final String COOKIE_NAME = "GATEWAY_SSO";
    /** HS256 needs a key of at least 256 bits. */
    static final int MIN_SECRET_BYTES = 32;
    private static final Logger LOG = LoggerFactory.getLogger(SsoAssertions.class);

    private final NimbusJwtEncoder encoder;
    private final NimbusJwtDecoder decoder;
    private final String issuer;
    private final String audience;
    private final Duration ttl;
    private final Clock clock;

    public SsoAssertions(SsoAssertionProperties properties) {
        this(properties, Clock.systemUTC());
    }

    public SsoAssertions(SsoAssertionProperties properties, Clock clock) {
        String secret = properties.secret();
        if (secret == null || secret.getBytes(StandardCharsets.UTF_8).length < MIN_SECRET_BYTES) {
            throw new IllegalArgumentException(
                    "sso.assertion.secret (SSO_ASSERTION_SECRET) must be set to at least " + MIN_SECRET_BYTES + " bytes");
        }
        if (properties.ttl().isNegative() || properties.ttl().isZero()) {
            throw new IllegalArgumentException("sso.assertion.ttl must be positive");
        }
        SecretKey key = new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), "HmacSHA256");
        this.issuer = properties.issuer();
        this.audience = properties.audience();
        this.ttl = properties.ttl();
        this.clock = clock;
        this.encoder = new NimbusJwtEncoder(new ImmutableSecret<>(key));
        // the algorithm is pinned: "none" or an asymmetric alg in the header is rejected
        this.decoder = NimbusJwtDecoder.withSecretKey(key).macAlgorithm(MacAlgorithm.HS256).build();
        JwtTimestampValidator timestamps = new JwtTimestampValidator(Duration.ofSeconds(30));
        timestamps.setClock(clock);
        OAuth2TokenValidator<Jwt> validator = new DelegatingOAuth2TokenValidator<>(
                timestamps,
                new JwtIssuerValidator(issuer),
                new JwtClaimValidator<Collection<String>>(JwtClaimNames.AUD, aud -> aud != null && aud.contains(audience)),
                // JwtTimestampValidator accepts a token without exp; an assertion must expire
                new JwtClaimValidator<Instant>(JwtClaimNames.EXP, exp -> exp != null),
                new JwtClaimValidator<String>(JwtClaimNames.SUB, sub -> sub != null && !sub.isBlank()));
        this.decoder.setJwtValidator(validator);
    }

    /** A new assertion for {@code username}, valid for the configured TTL. */
    public String issue(String username) {
        Instant now = clock.instant();
        JwtClaimsSet claims = JwtClaimsSet.builder()
                .issuer(issuer)
                .audience(List.of(audience))
                .subject(username)
                .issuedAt(now)
                .expiresAt(now.plus(ttl))
                .id(UUID.randomUUID().toString())
                .build();
        return encoder.encode(JwtEncoderParameters.from(JwsHeader.with(MacAlgorithm.HS256).build(), claims))
                .getTokenValue();
    }

    /** The username a valid assertion carries, or {@code null} if it is malformed, forged, expired or not for us. */
    public String verify(String token) {
        Jwt jwt = decode(token);
        return jwt == null ? null : jwt.getSubject();
    }

    /**
     * Whether {@code token} is a valid assertion for {@code username} with at least half its
     * lifetime left; otherwise the gateway issues a new one.
     */
    public boolean isFreshFor(String token, String username) {
        Jwt jwt = decode(token);
        return jwt != null && jwt.getSubject().equals(username)
                && Duration.between(clock.instant(), jwt.getExpiresAt()).compareTo(ttl.dividedBy(2)) >= 0;
    }

    public Duration ttl() {
        return ttl;
    }

    private Jwt decode(String token) {
        if (token == null || token.isBlank()) {
            return null;
        }
        try {
            return decoder.decode(token);
        } catch (JwtException ex) {
            LOG.debug("Rejected SSO assertion: {}", ex.getMessage());
            return null;
        }
    }
}
