package com.github.brane08.oauth2.e2e;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Logout from either gateway ends the user's session at the gateway and at the auth server
 * (OIDC RP-initiated logout), then lands on the gateway's home page.
 */
class LogoutIT extends E2eTest {

    @BeforeAll
    static void defaultProfile() {
        ComposeStack.useGatewayProfile("");   // ping-preauth has no ID token: nothing to end at the auth server
    }

    @ParameterizedTest
    @ValueSource(strings = {Urls.SSO, Urls.SSO_FLUX})
    void logoutEndsTheGatewayAndTheAuthServerSession(String edge) throws Exception {
        Browser browser = new Browser();
        assertThat(browser.navigate(edge + "/mvc/").last().statusCode()).isEqualTo(200);
        String redirectUri = edge + "/login/oauth2/code/client-oidc";
        assertThat(authorizeLocation(browser, redirectUri)).as("logged in at the auth server").startsWith(redirectUri + "?code=");

        HttpResponse<String> home = browser.get(edge + "/home", "Accept", Browser.HTML);
        HttpResponse<String> logout = browser.postForm(edge + "/logout", Map.of("_csrf", csrfToken(home.body())),
                "Accept", Browser.HTML);

        assertThat(logout.statusCode()).as(logout.body()).isEqualTo(302);
        String endSession = logout.headers().firstValue("Location").orElseThrow();
        assertThat(endSession).startsWith(Urls.AUTH + "/connect/logout?id_token_hint=")
                .contains("post_logout_redirect_uri=" + edge + "/home");
        HttpResponse<String> ended = browser.get(endSession, "Accept", Browser.HTML);
        assertThat(ended.statusCode()).as(ended.body()).isEqualTo(302);
        assertThat(ended.headers().firstValue("Location")).hasValue(edge + "/home");

        // the auth server no longer knows the browser: without a fresh assertion it does not issue a code
        browser.removeCookie("GATEWAY_SSO");
        assertThat(authorizeLocation(browser, redirectUri)).doesNotStartWith(redirectUri);
        // and the gateway session is gone
        assertThat(browser.get(edge + "/mvc/api", "Accept", "application/json").statusCode()).isEqualTo(401);
    }

    /** Where the auth server sends an authorization request (a code only for a known user). */
    private static String authorizeLocation(Browser browser, String redirectUri) throws Exception {
        HttpResponse<String> response = browser.get(Urls.AUTH + "/oauth2/authorize?response_type=code&scope=openid"
                + "&client_id=" + Urls.CLIENT_ID + "&redirect_uri=" + URLEncoder.encode(redirectUri, StandardCharsets.UTF_8)
                + "&state=e2e&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256",
                "Accept", Browser.HTML);
        assertThat(response.statusCode()).as(response.body()).isEqualTo(302);
        return URI.create(Urls.AUTH + "/").resolve(response.headers().firstValue("Location").orElseThrow()).toString();
    }

    private static String csrfToken(String html) {
        Matcher m = Pattern.compile("name=\"_csrf\" value=\"([^\"]+)\"").matcher(html);
        assertThat(m.find()).as("logout form in %s", html).isTrue();
        return m.group(1);
    }
}
