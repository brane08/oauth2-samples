package com.github.brane08.oauth2.e2e;

/** Public endpoints of the compose stack (names resolve via the jdk.net.hosts.file set by failsafe). */
final class Urls {
    /** httpd SSO simulator in front of sso-gateway-mvc. */
    static final String SSO = "https://sso.example.local:8040";
    static final String AUTH = "https://auth.example.local:8077";

    /** The OIDC client registered by the auth server for the gateway (JdbcRegisteredClientRepository). */
    static final String CLIENT_ID = "2e8347f2-ccac-4d03-bc2c-cc733ec4da10";
    static final String CLIENT_SECRET = System.getProperty("e2e.client-secret", "changeit");
    static final String REDIRECT_URI = SSO + "/login/oauth2/code/client-oidc";
    /** Shared by the gateway and the auth server to sign/verify GATEWAY_SSO (compose's default). */
    static final String SSO_ASSERTION_SECRET = System.getProperty("e2e.sso-assertion-secret",
            System.getenv().getOrDefault("SSO_ASSERTION_SECRET", "local-dev-sso-assertion-secret-change-me"));

    private Urls() {
    }
}
