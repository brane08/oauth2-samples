package com.github.brane08.oauth2.sso.filter;

import org.springframework.cloud.gateway.server.mvc.filter.SimpleFilterSupplier;
import org.springframework.web.servlet.function.HandlerFilterFunction;
import org.springframework.web.servlet.function.ServerRequest;
import org.springframework.web.servlet.function.ServerResponse;

/**
 * For routes under the {@code ping-preauth} profile: forwards the pre-auth identity header to the
 * routed backend (once, as the edge set it). The gateway's own cookies are removed by
 * {@code StripGatewayCookies}; backends authenticate the user from the bearer token
 * {@code TokenRelay} adds.
 */
public final class PingHeaderRelayFilterFunctions {

    public static final String PING_USER_HEADER = "Sm_user";

    private PingHeaderRelayFilterFunctions() {
    }

    public static HandlerFilterFunction<ServerResponse, ServerResponse> pingHeaderRelay() {
        return (request, next) -> {
            ServerRequest.Builder builder = ServerRequest.from(request);
            String user = request.headers().firstHeader(PING_USER_HEADER);
            if (user != null) {
                // ServerRequest.from() already copied the original headers: replace, don't append
                builder.headers(headers -> headers.set(PING_USER_HEADER, user));
            }
            return next.handle(builder.build());
        };
    }

    public static class FilterSupplier extends SimpleFilterSupplier {
        public FilterSupplier() {
            super(PingHeaderRelayFilterFunctions.class);
        }
    }
}
