package com.github.brane08.oauth2.sso.filter;

import org.springframework.cloud.gateway.server.mvc.filter.SimpleFilterSupplier;
import org.springframework.http.HttpHeaders;
import org.springframework.web.servlet.function.HandlerFilterFunction;
import org.springframework.web.servlet.function.ServerRequest;
import org.springframework.web.servlet.function.ServerResponse;

/**
 * For routes under the {@code ping-preauth} profile: forwards the pre-auth identity header to the
 * routed backend and drops the browser's cookies, so neither the gateway session nor the signed
 * {@code GATEWAY_SSO} assertion (a credential for the auth server) leaves the gateway. Backends
 * authenticate the user from the bearer token {@code TokenRelay} adds.
 */
public final class PingHeaderRelayFilterFunctions {

    public static final String PING_USER_HEADER = "Sm_user";

    private PingHeaderRelayFilterFunctions() {
    }

    public static HandlerFilterFunction<ServerResponse, ServerResponse> pingHeaderRelay() {
        return (request, next) -> {
            ServerRequest.Builder builder = ServerRequest.from(request);
            String user = request.headers().firstHeader(PING_USER_HEADER);
            // ServerRequest.from() already copied the original headers: replace, don't append
            builder.headers(headers -> {
                if (user != null) {
                    headers.set(PING_USER_HEADER, user);
                }
                headers.remove(HttpHeaders.COOKIE);
            });
            return next.handle(builder.build());
        };
    }

    public static class FilterSupplier extends SimpleFilterSupplier {
        public FilterSupplier() {
            super(PingHeaderRelayFilterFunctions.class);
        }
    }
}
