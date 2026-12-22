package com.github.brane08.oauth2.sso;

import com.github.brane08.oauth2.sso.assertion.PemKeys;
import com.github.brane08.oauth2.sso.assertion.SsoAssertionVerifier;
import org.springframework.core.io.ClassPathResource;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.ApplicationContext;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.test.web.reactive.server.WebTestClient;

import static org.assertj.core.api.Assertions.assertThat;

@SpringBootTest(properties = "sso.assertion.private-key=classpath:sso-assertion-test.key")
@Import(TestInfra.class)
class SsoGatewayApplicationTests {

    @Autowired
    ApplicationContext context;

    /** The auth server's side of the test key pair. */
    final SsoAssertionVerifier authServer = new SsoAssertionVerifier(
            PemKeys.publicKey(new ClassPathResource("sso-assertion-test.pub")), "sso-gateway", "oauth2-server",
            java.time.Clock.systemUTC());

    WebTestClient client;

    @BeforeEach
    void setUp() {
        // binds to the full WebFlux handler, including the Spring Security WebFilterChain
        client = WebTestClient.bindToApplicationContext(context).configureClient().build();
    }

    @Test
    void contextLoads() {
    }

    @Test
    void publicPagesRenderWithoutLogin() {
        client.get().uri("/home").exchange()
                .expectStatus().isOk()
                .expectBody(String.class).value(body -> assertThat(body).containsIgnoringCase("<html")
                        .contains("action=\"/logout\"", "name=\"_csrf\""));
        client.get().uri("/about").exchange().expectStatus().isOk();
    }

    @Test
    void apiCallsWithoutASessionGet401BrowsersTheLogin() {
        client.get().uri("/mvc/api").header("Accept", "application/json").exchange()
                .expectStatus().isUnauthorized().expectHeader().exists("WWW-Authenticate");
        client.get().uri("/mvc/").header("Accept", "text/html").header("X-Requested-With", "XMLHttpRequest").exchange()
                .expectStatus().isUnauthorized();
        client.get().uri("/mvc/").header("Accept", "text/html,*/*").exchange()
                .expectStatus().isFound().expectHeader().location("/oauth2/authorization/client-oidc");
    }

    @Test
    void logoutWithoutCsrfIsRefused() {
        client.post().uri("/logout").exchange().expectStatus().isForbidden();
    }

    @Test
    void protectedRouteStartsOidcLogin() {
        client.get().uri("/mvc/page").accept(MediaType.TEXT_HTML).exchange()
                .expectStatus().isFound()
                .expectHeader().valueEquals("Location", "/oauth2/authorization/client-oidc");
    }

    @Test
    void ssoHeaderIsTurnedIntoGatewayCookieByTheSecurityChain() {
        client.get().uri("/home").header("X-SSO-Token", "user1").exchange()
                .expectStatus().isOk()
                .expectCookie().value("GATEWAY_SSO", value ->
                        assertThat(authServer.verifyOnce(value)).as("a signed assertion for the SSO user").isEqualTo("user1"))
                .expectCookie().maxAge("GATEWAY_SSO", java.time.Duration.ofSeconds(60))
                .expectCookie().httpOnly("GATEWAY_SSO", true)
                .expectCookie().secure("GATEWAY_SSO", true)
                .expectCookie().sameSite("GATEWAY_SSO", "Lax");
    }
}
