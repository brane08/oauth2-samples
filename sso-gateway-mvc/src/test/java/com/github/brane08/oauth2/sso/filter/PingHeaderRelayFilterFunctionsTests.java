package com.github.brane08.oauth2.sso.filter;

import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.Test;
import org.springframework.http.converter.HttpMessageConverter;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.web.servlet.function.ServerRequest;
import org.springframework.web.servlet.function.ServerResponse;

import java.util.List;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;

class PingHeaderRelayFilterFunctionsTests {

    private static final List<HttpMessageConverter<?>> NO_CONVERTERS = List.of();

    private ServerRequest relay(MockHttpServletRequest servletRequest) throws Exception {
        AtomicReference<ServerRequest> forwarded = new AtomicReference<>();
        PingHeaderRelayFilterFunctions.pingHeaderRelay().filter(
                ServerRequest.create(servletRequest, NO_CONVERTERS),
                request -> {
                    forwarded.set(request);
                    return ServerResponse.ok().build();
                });
        return forwarded.get();
    }

    @Test
    void relaysPingUserHeaderButNoCookies() throws Exception {
        MockHttpServletRequest servletRequest = new MockHttpServletRequest("GET", "/mvc/page");
        servletRequest.addHeader(PingHeaderRelayFilterFunctions.PING_USER_HEADER, "alice");
        servletRequest.addHeader("Cookie", "GATEWAY_SSO=signed; GTWYSESSIONID=s; OTHER=x");
        servletRequest.setCookies(new Cookie("GATEWAY_SSO", "signed"), new Cookie("GTWYSESSIONID", "s"),
                new Cookie("OTHER", "x"));

        ServerRequest forwarded = relay(servletRequest);

        assertThat(forwarded.headers().header(PingHeaderRelayFilterFunctions.PING_USER_HEADER)).containsExactly("alice");
        // the signed assertion is a credential for the auth server: it never reaches a backend
        assertThat(forwarded.headers().header("Cookie")).isEmpty();
    }

    @Test
    void forwardsUnchangedWhenNothingToRelay() throws Exception {
        ServerRequest forwarded = relay(new MockHttpServletRequest("GET", "/mvc/page"));

        assertThat(forwarded.headers().firstHeader(PingHeaderRelayFilterFunctions.PING_USER_HEADER)).isNull();
        assertThat(forwarded.headers().header("Cookie")).isEmpty();
    }

    @Test
    void filterSupplierExposesTheRelayFunction() {
        assertThat(new PingHeaderRelayFilterFunctions.FilterSupplier().get()).isNotEmpty();
    }
}
