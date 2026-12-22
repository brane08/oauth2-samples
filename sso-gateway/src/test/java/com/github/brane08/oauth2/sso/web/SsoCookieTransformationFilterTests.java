package com.github.brane08.oauth2.sso.web;

import com.github.brane08.oauth2.sso.assertion.PemKeys;
import com.github.brane08.oauth2.sso.assertion.SsoAssertionIssuer;
import com.github.brane08.oauth2.sso.assertion.SsoAssertionVerifier;
import org.springframework.core.io.ClassPathResource;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpCookie;
import org.springframework.http.ResponseCookie;
import org.springframework.mock.http.server.reactive.MockServerHttpRequest;
import org.springframework.mock.web.server.MockServerWebExchange;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.core.context.ReactiveSecurityContextHolder;
import org.springframework.web.server.WebFilterChain;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.assertj.core.api.Assertions.assertThat;

class SsoCookieTransformationFilterTests {

    private static final Instant NOW = Instant.parse("2026-01-01T10:00:00Z");
    private static final SsoAssertionIssuer ISSUER = new SsoAssertionIssuer(
            PemKeys.privateKey(new ClassPathResource("sso-assertion-test.key")),
            "sso-gateway", "oauth2-server", Duration.ofSeconds(60), Clock.fixed(NOW, ZoneOffset.UTC));

    private final SsoCookieTransformationFilter filter = new SsoCookieTransformationFilter(ISSUER);
    /** What the auth server would do with the cookie. */
    private final SsoAssertionVerifier authServer = new SsoAssertionVerifier(
            PemKeys.publicKey(new ClassPathResource("sso-assertion-test.pub")),
            "sso-gateway", "oauth2-server", Clock.fixed(NOW, ZoneOffset.UTC));

    private MockServerWebExchange run(MockServerHttpRequest request, Authentication auth) {
        MockServerWebExchange exchange = MockServerWebExchange.from(request);
        AtomicBoolean continued = new AtomicBoolean();
        WebFilterChain chain = ex -> Mono.fromRunnable(() -> continued.set(true));
        Mono<Void> result = filter.filter(exchange, chain);
        if (auth != null) {
            result = result.contextWrite(ReactiveSecurityContextHolder.withAuthentication(auth));
        }
        StepVerifier.create(result).verifyComplete();
        assertThat(continued).as("chain always continues").isTrue();
        return exchange;
    }

    private static ResponseCookie gatewayCookie(MockServerWebExchange exchange) {
        return exchange.getResponse().getCookies().getFirst("GATEWAY_SSO");
    }

    private String issuedFor(MockServerHttpRequest request) {
        ResponseCookie cookie = gatewayCookie(run(request, null));
        return cookie == null ? null : authServer.verifyOnce(cookie.getValue());
    }

    @Test
    void headerTokenBecomesASignedShortLivedGatewayCookie() {
        MockServerWebExchange exchange = run(MockServerHttpRequest.get("/mvc/page").header("X-SSO-Token", "user1").build(), null);

        ResponseCookie cookie = gatewayCookie(exchange);
        assertThat(cookie.getValue()).as("not the bare username").isNotEqualTo("user1");
        assertThat(authServer.verifyOnce(cookie.getValue())).isEqualTo("user1");
        assertThat(cookie.isHttpOnly()).isTrue();
        assertThat(cookie.isSecure()).isTrue();
        assertThat(cookie.getSameSite()).isEqualTo("Lax");
        // shared with auth.example.local, where it is verified
        assertThat(cookie.getDomain()).isEqualTo("example.local");
        assertThat(cookie.getPath()).isEqualTo("/");
        assertThat(cookie.getMaxAge()).isEqualTo(Duration.ofSeconds(60));
        assertThat((Boolean) exchange.getAttribute("sso_cookie_processed")).isTrue();
    }

    @Test
    void originalSsoCookieIsUsedWhenNoHeader() {
        assertThat(issuedFor(MockServerHttpRequest.get("/mvc/page").cookie(new HttpCookie("SSO_TOKEN", "user2")).build()))
                .isEqualTo("user2");
    }

    @Test
    void headerWinsOverCookie() {
        assertThat(issuedFor(MockServerHttpRequest.get("/mvc/page").header("X-SSO-Token", "h")
                .cookie(new HttpCookie("SSO_TOKEN", "c")).build())).isEqualTo("h");
    }

    @Test
    void missingOrBlankTokenAddsNothing() {
        assertThat(gatewayCookie(run(MockServerHttpRequest.get("/mvc/page").build(), null))).isNull();
        assertThat(gatewayCookie(run(MockServerHttpRequest.get("/mvc/page").header("X-SSO-Token", "").build(), null))).isNull();
    }

    @Test
    void everyUnauthenticatedExchangeGetsANewAssertion() {
        for (String value : new String[]{ISSUER.issue("y"), "y", ISSUER.issue("admin")}) {
            ResponseCookie issued = gatewayCookie(run(MockServerHttpRequest.get("/mvc/page")
                    .cookie(new HttpCookie("GATEWAY_SSO", value)).header("X-SSO-Token", "y").build(), null));
            assertThat(issued.getValue()).as(value).isNotEqualTo(value);
            assertThat(authServer.verifyOnce(issued.getValue())).isEqualTo("y");
        }
    }

    @Test
    void authenticatedUserIsNotReissuedACookie() {
        MockServerWebExchange exchange = run(MockServerHttpRequest.get("/mvc/page").header("X-SSO-Token", "user1").build(),
                new TestingAuthenticationToken("bob", null, "USER"));

        assertThat(gatewayCookie(exchange)).isNull();
    }

    @Test
    void anonymousUserStillGetsCookie() {
        MockServerWebExchange exchange = run(MockServerHttpRequest.get("/mvc/page").header("X-SSO-Token", "user1").build(),
                new AnonymousAuthenticationToken("k", "anon", AuthorityUtils.createAuthorityList("ROLE_ANONYMOUS")));

        assertThat(gatewayCookie(exchange)).isNotNull();
    }

    @Test
    void authFlowsAndAlreadyProcessedExchangesAreSkipped() {
        assertThat(gatewayCookie(run(MockServerHttpRequest.get("/oauth2/authorization/x").header("X-SSO-Token", "u").build(), null))).isNull();
        assertThat(gatewayCookie(run(MockServerHttpRequest.get("/login/oauth2/code/x").header("X-SSO-Token", "u").build(), null))).isNull();

        MockServerWebExchange processed = MockServerWebExchange.from(MockServerHttpRequest.get("/mvc/page").header("X-SSO-Token", "u").build());
        processed.getAttributes().put("sso_cookie_processed", true);
        StepVerifier.create(filter.filter(processed, ex -> Mono.empty())).verifyComplete();
        assertThat(gatewayCookie(processed)).isNull();
    }

    @Test
    void unauthenticatedTokenInContextStillGetsCookie() {
        TestingAuthenticationToken notAuthenticated = new TestingAuthenticationToken("u", null);
        notAuthenticated.setAuthenticated(false);

        MockServerWebExchange exchange = run(MockServerHttpRequest.get("/mvc/page").header("X-SSO-Token", "user1").build(),
                notAuthenticated);

        assertThat(gatewayCookie(exchange)).isNotNull();
    }

    @Test
    void committedResponseIsLeftAlone() {
        MockServerWebExchange exchange = MockServerWebExchange.from(
                MockServerHttpRequest.get("/mvc/page").header("X-SSO-Token", "user1").build());
        StepVerifier.create(exchange.getResponse().setComplete()).verifyComplete();

        StepVerifier.create(filter.filter(exchange, ex -> Mono.empty())).verifyComplete();

        assertThat((Object) exchange.getAttribute("sso_cookie_processed")).isNull();
    }
}
