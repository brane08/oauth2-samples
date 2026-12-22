package com.github.brane08.oauth2.sso.filter;

import org.springframework.cloud.gateway.server.mvc.filter.SimpleFilterSupplier;
import org.springframework.http.HttpHeaders;
import org.springframework.web.servlet.function.HandlerFilterFunction;
import org.springframework.web.servlet.function.ServerRequest;
import org.springframework.web.servlet.function.ServerResponse;

import java.util.Arrays;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * {@code StripGatewayCookies}: removes the gateway's own cookies from the request it routes. The
 * signed {@code GATEWAY_SSO} assertion is a credential for the auth server, and the gateway's
 * session and CSRF cookies mean nothing to a backend; the backend's own cookies (e.g. the Vaadin
 * client's session) pass through.
 */
public final class GatewayCookieFilterFunctions {

    /** GATEWAY_SSO, the gateway session (server.servlet.session.cookie.name) and its CSRF cookie. */
    public static final Set<String> GATEWAY_COOKIES = Set.of("GATEWAY_SSO", "GTWYSESSIONID", "XSRF-TOKEN");

    private GatewayCookieFilterFunctions() {
    }

    public static HandlerFilterFunction<ServerResponse, ServerResponse> stripGatewayCookies() {
        return (request, next) -> {
            List<String> kept = request.headers().header(HttpHeaders.COOKIE).stream()
                    .flatMap(header -> Arrays.stream(header.split(";")))
                    .map(String::strip)
                    .filter(pair -> !pair.isEmpty() && !GATEWAY_COOKIES.contains(name(pair)))
                    .toList();
            return next.handle(ServerRequest.from(request).headers(headers -> {
                headers.remove(HttpHeaders.COOKIE);
                if (!kept.isEmpty()) {
                    headers.set(HttpHeaders.COOKIE, kept.stream().collect(Collectors.joining("; ")));
                }
            }).build());
        };
    }

    private static String name(String pair) {
        int eq = pair.indexOf('=');
        return (eq < 0 ? pair : pair.substring(0, eq)).strip();
    }

    public static class FilterSupplier extends SimpleFilterSupplier {
        public FilterSupplier() {
            super(GatewayCookieFilterFunctions.class);
        }
    }
}
