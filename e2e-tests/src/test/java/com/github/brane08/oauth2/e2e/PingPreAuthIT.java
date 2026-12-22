package com.github.brane08.oauth2.e2e;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Order;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;

import java.net.http.HttpResponse;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * sso-gateway-mvc under the {@code ping-preauth} profile: the fronting SSO (httpd here) asserts
 * the user in {@code Sm_user}; the gateway trusts it instead of running a browser OIDC login, gets
 * the user's tokens over the back channel and relays them like the default mode.
 *
 * <p>Runs last, so the gateway is recreated once; the original profile is restored at the end.
 */
@Order(Integer.MAX_VALUE)
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class PingPreAuthIT extends E2eTest {

    @BeforeAll
    void switchToPingPreAuth() {
        ComposeStack.useGatewayProfile("ping-preauth");
    }

    @Test
    void edgeIdentityIsTrustedWithoutAnOidcLogin() throws Exception {
        Browser browser = new Browser();

        Browser.Navigation home = browser.navigate(Urls.SSO + "/home");

        assertThat(home.urls()).as("no redirect to the auth server").containsExactly(Urls.SSO + "/home");
        assertThat(home.last().statusCode()).isEqualTo(200);
        assertThat(home.last().body()).contains("gateway home page");
        assertThat(cookies(home.last()))
                .anyMatch(c -> c.startsWith("GATEWAY_SSO=ey") && c.contains("Domain=example.local") && c.contains("Max-Age=300"))
                .anyMatch(c -> c.startsWith("GTWYSESSIONID="));
        assertThat(gatewayAssertionSubject(cookies(home.last()))).as("signed assertion for the edge user").isEqualTo("user1");
    }

    @Test
    void identityHeadersFromTheClientAreReplacedAtTheEdge() throws Exception {
        Browser browser = new Browser();

        HttpResponse<String> response = browser.get(Urls.SSO + "/home", "Accept", Browser.HTML,
                "Sm_user", "admin", "X-SSO-Token", "admin");

        assertThat(response.statusCode()).isEqualTo(200);
        // httpd's RequestHeader set overwrites both; the gateway derives the SSO cookie from them
        assertThat(gatewayAssertionSubject(cookies(response))).isEqualTo("user1");
    }

    /**
     * The gateway gets the user's tokens over the back channel (SsoBackChannelAuthorizedClientProvider)
     * and TokenRelay forwards them: every client works with no OIDC redirect in the browser.
     */
    @Test
    void routesRelayATokenObtainedOverTheBackChannel() throws Exception {
        Browser browser = new Browser();

        Browser.Navigation page = browser.navigate(Urls.SSO + "/mvc/");
        assertThat(page.urls()).as("no browser redirects").containsExactly(Urls.SSO + "/mvc/");
        assertThat(page.last().statusCode()).isEqualTo(200);
        assertThat(page.last().body()).contains("hx-post=\"/mvc/countries/search\"");

        HttpResponse<String> api = browser.get(Urls.SSO + "/mvc/api", "Accept", "application/json");
        assertThat(api.statusCode()).as(api.body()).isEqualTo(200);
        assertThat(json(api.body()).get("reqestedBy").asString()).isEqualTo("user1");

        HttpResponse<String> userinfo = browser.get(Urls.SSO + "/userinfo", "Accept", "application/json");
        assertThat(userinfo.statusCode()).as(userinfo.body()).isEqualTo(200);
        assertThat(json(userinfo.body()).get("sub").asString()).isEqualTo("user1");

        for (String route : List.of("/flux/", "/vaadin/")) {
            HttpResponse<String> response = browser.get(Urls.SSO + route, "Accept", Browser.HTML);
            assertThat(response.statusCode()).as(route).isEqualTo(200);
        }

        HttpResponse<String> search = browser.get(Urls.SSO + "/mvc/countries/search?keyword=ar", "HX-Request", "true");
        assertThat(search.statusCode()).isEqualTo(200);
        assertThat(search.body()).contains("Argentina").contains("Bulgaria");
    }

    @Test
    void aNewSessionForTheSameUserReusesTheStoredToken() throws Exception {
        // tokens are stored per principal (Mongo), so another browser of user1 needs no new grant
        for (int i = 0; i < 2; i++) {
            HttpResponse<String> api = new Browser().get(Urls.SSO + "/mvc/api", "Accept", "application/json");
            assertThat(api.statusCode()).as(api.body()).isEqualTo(200);
        }
    }

    private static List<String> cookies(HttpResponse<?> response) {
        return response.headers().allValues("Set-Cookie");
    }
}
