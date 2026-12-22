package com.github.brane08.oauth2.sso.assertion;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;

import java.time.Duration;

/**
 * {@code sso.assertion.*}: the secret the gateways and the auth server share (env
 * {@code SSO_ASSERTION_SECRET}, at least 32 bytes), who issues the assertion, who it is for, and
 * how long it is valid.
 */
@ConfigurationProperties("sso.assertion")
public record SsoAssertionProperties(String secret,
                                     @DefaultValue("sso-gateway") String issuer,
                                     @DefaultValue("oauth2-server") String audience,
                                     @DefaultValue("5m") Duration ttl) {
}
