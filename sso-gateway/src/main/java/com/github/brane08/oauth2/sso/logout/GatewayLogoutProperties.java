package com.github.brane08.oauth2.sso.logout;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;

/**
 * {@code sso.logout.*}: where logout sends the browser (the auth server's OIDC end-session
 * endpoint, then back to {@code post-logout-path} on the gateway) and where it revokes the
 * user's refresh token.
 */
@ConfigurationProperties("sso.logout")
public record GatewayLogoutProperties(@DefaultValue("https://auth.example.local:8077/connect/logout") String endSessionUri,
                                      @DefaultValue("https://auth.example.local:8077/oauth2/revoke") String revocationUri,
                                      @DefaultValue("/home") String postLogoutPath,
                                      @DefaultValue("client-oidc") String registrationId) {
}
