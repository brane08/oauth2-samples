package com.github.brane08.oauth2.e2e;

/** Public endpoints of the compose stack (names resolve via the jdk.net.hosts.file set by failsafe). */
final class Urls {
    /** httpd SSO simulator in front of sso-gateway-mvc. */
    static final String SSO = "https://sso.example.local:8040";
    /** httpd SSO simulator in front of the reactive sso-gateway. */
    static final String SSO_FLUX = "https://sso-flux.example.local:8041";
    static final String AUTH = "https://auth.example.local:8077";

    /** The OIDC client registered by the auth server for the gateway (JdbcRegisteredClientRepository). */
    static final String CLIENT_ID = "2e8347f2-ccac-4d03-bc2c-cc733ec4da10";
    static final String CLIENT_SECRET = System.getProperty("e2e.client-secret",
            ComposeStack.SECRETS.getOrDefault("DEFAULT_CLIENT_SECRET", ""));
    static final String REDIRECT_URI = SSO + "/login/oauth2/code/client-oidc";

    private Urls() {
    }
}
