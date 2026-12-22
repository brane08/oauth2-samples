package com.github.brane08.oauth2.sso.web;

import org.junit.jupiter.api.Test;
import org.springframework.mock.http.server.reactive.MockServerHttpRequest;
import org.springframework.mock.web.server.MockServerWebExchange;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;

import java.util.List;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;

class StripGatewayCookiesFilterTests {

    private static List<String> forwardedCookies(String... cookieHeaders) {
        MockServerHttpRequest.BaseBuilder<?> request = MockServerHttpRequest.get("https://sso-flux.example.local:8041/mvc/");
        for (String header : cookieHeaders) {
            request.header("Cookie", header);
        }
        AtomicReference<ServerWebExchange> forwarded = new AtomicReference<>();
        StepVerifier.create(new StripGatewayCookiesFilter().filter(MockServerWebExchange.from(request.build()), exchange -> {
            forwarded.set(exchange);
            return Mono.empty();
        })).verifyComplete();
        return forwarded.get().getRequest().getHeaders().getOrEmpty("Cookie");
    }

    @Test
    void gatewayCookiesAreRemovedTheBackendsOwnKept() {
        assertThat(forwardedCookies("GATEWAY_SSO=ey.jwt.sig; JSESSIONID=app; SESSION=gw", "XSRF-TOKEN=x; theme=dark;;"))
                .containsExactly("JSESSIONID=app; theme=dark");
    }

    @Test
    void onlyGatewayCookiesOrNoneMeansNoCookieHeader() {
        assertThat(forwardedCookies("GATEWAY_SSO=a; SESSION=b")).isEmpty();
        assertThat(forwardedCookies()).isEmpty();
        assertThat(forwardedCookies("flag")).containsExactly("flag");
        assertThat(new StripGatewayCookiesFilter().getOrder()).isZero();
    }
}
