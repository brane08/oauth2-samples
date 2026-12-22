package com.github.brane08.oauth2.sso.web;

import org.springframework.cloud.gateway.filter.GatewayFilterChain;
import org.springframework.cloud.gateway.filter.GlobalFilter;
import org.springframework.core.Ordered;
import org.springframework.http.HttpHeaders;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

import java.util.Arrays;
import java.util.List;
import java.util.Set;

/**
 * Removes the gateway's own cookies from every routed request: the signed {@code GATEWAY_SSO}
 * assertion is a credential for the auth server, and the gateway's session and CSRF cookies mean
 * nothing to a backend. The backend's own cookies pass through.
 */
@Component
public class StripGatewayCookiesFilter implements GlobalFilter, Ordered {

    /** GATEWAY_SSO, the WebFlux session cookie and the CSRF cookie of CookieServerCsrfTokenRepository. */
    static final Set<String> GATEWAY_COOKIES = Set.of("GATEWAY_SSO", "SESSION", "XSRF-TOKEN");

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, GatewayFilterChain chain) {
        List<String> kept = exchange.getRequest().getHeaders().getOrEmpty(HttpHeaders.COOKIE).stream()
                .flatMap(header -> Arrays.stream(header.split(";")))
                .map(String::strip)
                .filter(pair -> !pair.isEmpty() && !GATEWAY_COOKIES.contains(name(pair)))
                .toList();
        return chain.filter(exchange.mutate().request(request -> request.headers(headers -> {
            headers.remove(HttpHeaders.COOKIE);
            if (!kept.isEmpty()) {
                headers.set(HttpHeaders.COOKIE, String.join("; ", kept));
            }
        })).build());
    }

    private static String name(String pair) {
        int eq = pair.indexOf('=');
        return (eq < 0 ? pair : pair.substring(0, eq)).strip();
    }

    @Override
    public int getOrder() {
        // before the routing filters (NettyRoutingFilter runs at Ordered.LOWEST_PRECEDENCE)
        return 0;
    }
}
