package com.github.brane08.oauth2.sso.assertion;

import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.JwsHeader;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.security.oauth2.jwt.NimbusJwtEncoder;

import java.security.interfaces.RSAPrivateCrtKey;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.UUID;

/**
 * Gateway side: signs the {@value SsoAssertions#COOKIE_NAME} assertion (RS256: {@code iss},
 * {@code aud}, {@code sub} = username, {@code iat}, {@code exp}, a unique {@code jti}) for the user
 * the fronting SSO authenticated.
 */
public final class SsoAssertionIssuer {

    private final NimbusJwtEncoder encoder;
    private final String keyId;
    private final String issuer;
    private final String audience;
    private final Duration ttl;
    private final Clock clock;

    public SsoAssertionIssuer(SsoAssertionProperties properties) {
        this(PemKeys.privateKey(SsoAssertions.requireKey(properties.privateKey(), "private-key")),
                properties.issuer(), properties.audience(), properties.ttl(), Clock.systemUTC());
    }

    public SsoAssertionIssuer(RSAPrivateKey privateKey, String issuer, String audience, Duration ttl, Clock clock) {
        SsoAssertions.requirePositive(ttl);
        if (!(privateKey instanceof RSAPrivateCrtKey crt)) {
            throw new IllegalArgumentException("sso.assertion.private-key must be an RSA private key with CRT parameters");
        }
        RSAPublicKey publicKey = SsoAssertions.publicKeyOf(crt);
        this.keyId = SsoAssertions.keyId(publicKey);
        RSAKey jwk = new RSAKey.Builder(publicKey).privateKey(privateKey).keyID(keyId).build();
        this.encoder = new NimbusJwtEncoder(new ImmutableJWKSet<>(new JWKSet(jwk)));
        this.issuer = issuer;
        this.audience = audience;
        this.ttl = ttl;
        this.clock = clock;
    }

    /** A new, single-use assertion for {@code username}, valid for the configured TTL. */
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
        JwsHeader header = JwsHeader.with(SignatureAlgorithm.RS256).keyId(keyId).build();
        return encoder.encode(JwtEncoderParameters.from(header, claims)).getTokenValue();
    }

    public Duration ttl() {
        return ttl;
    }
}
