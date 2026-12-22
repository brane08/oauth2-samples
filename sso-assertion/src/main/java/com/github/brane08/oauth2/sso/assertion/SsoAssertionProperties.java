package com.github.brane08.oauth2.sso.assertion;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;
import org.springframework.core.io.Resource;

import java.time.Duration;

/**
 * {@code sso.assertion.*}. The gateways sign with {@code private-key} (PKCS#8 PEM, RSA); the auth
 * server verifies with {@code public-key} (X.509 PEM) and never holds the private key, so it
 * cannot mint assertions itself. {@code ttl} is how long an assertion is valid: it only has to
 * cover the redirect from the gateway to the auth server.
 */
@ConfigurationProperties("sso.assertion")
public record SsoAssertionProperties(Resource privateKey,
                                     Resource publicKey,
                                     @DefaultValue("sso-gateway") String issuer,
                                     @DefaultValue("oauth2-server") String audience,
                                     @DefaultValue("60s") Duration ttl) {
}
