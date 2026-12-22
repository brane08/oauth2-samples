package com.github.brane08.oauth2.e2e;

import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;

import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Base64;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/** The auth server on its own: Postgres-backed clients/authorizations, Mongo sessions, real TLS. */
class AuthServerIT extends E2eTest {

    @Test
    void discoveryAndJwksArePublished() throws Exception {
        Browser browser = new Browser();

        JsonNode discovery = json(browser.get(Urls.AUTH + "/.well-known/openid-configuration").body());
        assertThat(discovery.get("issuer").asString()).isEqualTo(Urls.AUTH);
        assertThat(discovery.get("token_endpoint").asString()).isEqualTo(Urls.AUTH + "/oauth2/token");

        JsonNode jwks = json(browser.get(Urls.AUTH + "/oauth2/jwks").body());
        assertThat(jwks.get("keys").size()).isGreaterThan(0);
    }

    @Test
    void unauthenticatedApiCallersGet401AndBrowsersAreSentToTheGateway() throws Exception {
        Browser browser = new Browser();

        HttpResponse<String> api = browser.get(Urls.AUTH + "/some/page", "Accept", "application/json");
        assertThat(api.statusCode()).isEqualTo(401);
        assertThat(api.body()).contains("unauthorized");

        assertThat(browser.get(Urls.AUTH + "/some/page").statusCode()).as("no Accept header").isEqualTo(401);

        HttpResponse<String> page = browser.get(Urls.AUTH + "/some/page", "Accept", Browser.HTML);
        assertThat(page.statusCode()).isEqualTo(302);
        assertThat(page.headers().firstValue("Location")).hasValue(Urls.SSO + "?sso_continue=1");
    }

    @Test
    void clientCredentialsTokenIsActiveOnIntrospection() throws Exception {
        Browser client = new Browser();
        String basic = basicAuth(Urls.CLIENT_ID, Urls.CLIENT_SECRET);

        HttpResponse<String> token = client.postForm(Urls.AUTH + "/oauth2/token",
                Map.of("grant_type", "client_credentials", "scope", "openid"), "Authorization", basic);
        assertThat(token.statusCode()).as(token.body()).isEqualTo(200);
        String accessToken = json(token.body()).get("access_token").asString();

        JsonNode introspection = json(client.postForm(Urls.AUTH + "/oauth2/introspect",
                Map.of("token", accessToken), "Authorization", basic).body());
        assertThat(introspection.get("active").asBoolean()).isTrue();
        assertThat(introspection.get("client_id").asString()).isEqualTo(Urls.CLIENT_ID);

        HttpResponse<String> wrongSecret = client.postForm(Urls.AUTH + "/oauth2/token",
                Map.of("grant_type", "client_credentials"), "Authorization", basicAuth(Urls.CLIENT_ID, "wrong"));
        assertThat(wrongSecret.statusCode()).isEqualTo(401);
    }

    /**
     * The code flow the gateway runs, done by hand so the tokens are visible: a signed GATEWAY_SSO
     * assertion authenticates user1, PKCE S256 binds the code, and the stored authorization (with
     * its roles claim) must read back for /userinfo, introspection and refresh.
     */
    @Test
    void authorizationCodeFlowIssuesTokensWithRolesThatStayUsable() throws Exception {
        Browser browser = new Browser();
        browser.addDomainCookie("GATEWAY_SSO", ssoAssertion("user1"));
        String verifier = randomUrlSafe(32);
        String challenge = Base64.getUrlEncoder().withoutPadding()
                .encodeToString(MessageDigest.getInstance("SHA-256").digest(verifier.getBytes(StandardCharsets.US_ASCII)));
        String authorize = Urls.AUTH + "/oauth2/authorize?response_type=code&client_id=" + Urls.CLIENT_ID
                + "&scope=openid%20profile&state=e2e&redirect_uri=" + URLEncoder.encode(Urls.REDIRECT_URI, StandardCharsets.UTF_8)
                + "&code_challenge=" + challenge + "&code_challenge_method=S256";

        String code = authorizationCode(browser, authorize);

        String basic = basicAuth(Urls.CLIENT_ID, Urls.CLIENT_SECRET);
        HttpResponse<String> tokenResponse = browser.postForm(Urls.AUTH + "/oauth2/token", Map.of(
                "grant_type", "authorization_code", "code", code,
                "redirect_uri", Urls.REDIRECT_URI, "code_verifier", verifier), "Authorization", basic);
        assertThat(tokenResponse.statusCode()).as(tokenResponse.body()).isEqualTo(200);
        JsonNode tokens = json(tokenResponse.body());
        String accessToken = tokens.get("access_token").asString();

        JsonNode claims = jwtClaims(accessToken);
        assertThat(claims.get("sub").asString()).isEqualTo("user1");
        assertThat(claims.get("iss").asString()).isEqualTo(Urls.AUTH);
        assertThat(claims.get("roles").toString()).isEqualTo("[\"USER\"]");
        assertThat(jwtClaims(tokens.get("id_token").asString()).has("roles")).as("ID token").isFalse();

        HttpResponse<String> userinfo = browser.get(Urls.AUTH + "/userinfo", "Authorization", "Bearer " + accessToken);
        assertThat(userinfo.statusCode()).as(userinfo.body()).isEqualTo(200);
        assertThat(json(userinfo.body()).get("sub").asString()).isEqualTo("user1");

        JsonNode introspection = json(browser.postForm(Urls.AUTH + "/oauth2/introspect",
                Map.of("token", accessToken), "Authorization", basic).body());
        assertThat(introspection.get("active").asBoolean()).isTrue();
        assertThat(introspection.get("roles").get(0).asString()).isEqualTo("USER");

        HttpResponse<String> refreshed = browser.postForm(Urls.AUTH + "/oauth2/token", Map.of(
                "grant_type", "refresh_token", "refresh_token", tokens.get("refresh_token").asString()),
                "Authorization", basic);
        assertThat(refreshed.statusCode()).as(refreshed.body()).isEqualTo(200);
        assertThat(jwtClaims(json(refreshed.body()).get("access_token").asString()).get("roles").toString())
                .isEqualTo("[\"USER\"]");

        // a code is single use
        HttpResponse<String> replay = browser.postForm(Urls.AUTH + "/oauth2/token", Map.of(
                "grant_type", "authorization_code", "code", code,
                "redirect_uri", Urls.REDIRECT_URI, "code_verifier", verifier), "Authorization", basic);
        assertThat(replay.statusCode()).isEqualTo(400);
    }

    @Test
    void unknownUserCookieGetsNoCodeAndIsSentBackToTheGateway() throws Exception {
        Browser browser = new Browser();
        browser.addDomainCookie("GATEWAY_SSO", ssoAssertion("nobody"));
        String authorize = Urls.AUTH + "/oauth2/authorize?response_type=code&client_id=" + Urls.CLIENT_ID
                + "&scope=openid&redirect_uri=" + URLEncoder.encode(Urls.REDIRECT_URI, StandardCharsets.UTF_8)
                + "&code_challenge=" + "x".repeat(43) + "&code_challenge_method=S256";

        HttpResponse<String> response = browser.get(authorize, "Accept", Browser.HTML);

        assertThat(response.statusCode()).isEqualTo(302);
        assertThat(response.headers().firstValue("Location").orElseThrow())
                .startsWith(Urls.SSO + "?sso_continue=")
                .doesNotContain("code=");
    }

    /**
     * Reaching the auth server directly (port 8077) with a username cookie, an assertion signed
     * with a key other than the gateway's, or an expired one is no login: no code, back to the gateway.
     */
    @Test
    void unsignedForgedOrExpiredAssertionsAreNotALogin() throws Exception {
        String[] cookies = {
                "user1",
                ssoAssertion("user1", foreignKey(), Instant.now().plusSeconds(60)),
                ssoAssertion("user1", gatewayKey(), Instant.now().minusSeconds(120))
        };
        String authorize = Urls.AUTH + "/oauth2/authorize?response_type=code&client_id=" + Urls.CLIENT_ID
                + "&scope=openid&redirect_uri=" + URLEncoder.encode(Urls.REDIRECT_URI, StandardCharsets.UTF_8)
                + "&code_challenge=" + "x".repeat(43) + "&code_challenge_method=S256";
        for (String cookie : cookies) {
            Browser browser = new Browser();
            browser.addDomainCookie("GATEWAY_SSO", cookie);

            HttpResponse<String> response = browser.get(authorize, "Accept", Browser.HTML);

            assertThat(response.statusCode()).isEqualTo(302);
            assertThat(response.headers().firstValue("Location").orElseThrow())
                    .startsWith(Urls.SSO + "?sso_continue=").doesNotContain("code=");
            assertThat(browser.get(Urls.AUTH + "/userinfo", "Accept", "application/json").statusCode())
                    .as("no auth-server session either").isEqualTo(401);
        }
    }

    /** A captured assertion is worth one login: replayed from another browser it gets no code. */
    @Test
    void anAssertionIsAcceptedOnlyOnce() throws Exception {
        String assertion = ssoAssertion("user1");
        String authorize = Urls.AUTH + "/oauth2/authorize?response_type=code&client_id=" + Urls.CLIENT_ID
                + "&scope=openid&redirect_uri=" + URLEncoder.encode(Urls.REDIRECT_URI, StandardCharsets.UTF_8)
                + "&code_challenge=" + "x".repeat(43) + "&code_challenge_method=S256";

        Browser first = new Browser();
        first.addDomainCookie("GATEWAY_SSO", assertion);
        assertThat(first.get(authorize, "Accept", Browser.HTML).headers().firstValue("Location").orElseThrow())
                .as("logged in, resumes the authorize request").startsWith(Urls.AUTH + "/oauth2/authorize");

        Browser replay = new Browser();
        replay.addDomainCookie("GATEWAY_SSO", assertion);
        assertThat(replay.get(authorize, "Accept", Browser.HTML).headers().firstValue("Location").orElseThrow())
                .startsWith(Urls.SSO + "?sso_continue=");
    }

    /** Follows the auth server's own redirects (session resume) until it redirects to the client. */
    private static String authorizationCode(Browser browser, String authorizeUrl) throws Exception {
        URI next = URI.create(authorizeUrl);
        for (int i = 0; i < 5; i++) {
            HttpResponse<String> response = browser.get(next.toString(), "Accept", Browser.HTML);
            assertThat(response.statusCode()).as("%s -> %s", next, response.body()).isEqualTo(302);
            URI location = next.resolve(response.headers().firstValue("Location").orElseThrow());
            if (location.toString().startsWith(Urls.REDIRECT_URI)) {
                assertThat(location.getQuery()).contains("state=e2e");
                return queryParam(location, "code");
            }
            assertThat(location.getHost()).as("stays on the auth server").isEqualTo(URI.create(Urls.AUTH).getHost());
            next = location;
        }
        throw new AssertionError("no authorization code issued for " + authorizeUrl);
    }

    private static String queryParam(URI uri, String name) {
        for (String pair : uri.getRawQuery().split("&")) {
            String[] kv = pair.split("=", 2);
            if (kv[0].equals(name)) {
                return java.net.URLDecoder.decode(kv[1], StandardCharsets.UTF_8);
            }
        }
        throw new AssertionError(name + " missing in " + uri);
    }

    private static String randomUrlSafe(int bytes) {
        byte[] random = new byte[bytes];
        new SecureRandom().nextBytes(random);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(random);
    }
}
