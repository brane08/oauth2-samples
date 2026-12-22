package com.github.brane08.oauth2.sso.web;

import org.junit.jupiter.api.Test;
import org.springframework.cloud.gateway.support.ServerWebExchangeUtils;
import org.springframework.core.Ordered;
import org.springframework.mock.http.server.reactive.MockServerHttpRequest;
import org.springframework.mock.web.server.MockServerWebExchange;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;

import java.net.URI;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.assertj.core.api.Assertions.assertThat;

class LogTransformedUrlFilterTests {

    @Test
    void runsLastAndAlwaysDelegates() {
        LogTransformedUrlFilter filter = new LogTransformedUrlFilter();
        MockServerWebExchange exchange = MockServerWebExchange.from(MockServerHttpRequest.get("/mvc/page").build());
        exchange.getAttributes().put(ServerWebExchangeUtils.GATEWAY_REQUEST_URL_ATTR, URI.create("https://sso-client1:8081/mvc/page"));
        AtomicBoolean delegated = new AtomicBoolean();

        StepVerifier.create(filter.filter(exchange, ex -> Mono.fromRunnable(() -> delegated.set(true)))).verifyComplete();

        assertThat(delegated).isTrue();
        assertThat(filter.getOrder()).isEqualTo(Ordered.LOWEST_PRECEDENCE);
    }
}
