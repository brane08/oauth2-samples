package com.github.brane08.oauth2.sso.filter;

import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.web.servlet.function.ServerRequest;
import org.springframework.web.servlet.function.ServerResponse;

import java.util.List;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;

class GatewayCookieFilterFunctionsTests {

    private static ServerRequest forward(String... cookieHeaders) throws Exception {
        MockHttpServletRequest servletRequest = new MockHttpServletRequest("GET", "/vaadin/");
        for (String header : cookieHeaders) {
            servletRequest.addHeader("Cookie", header);
        }
        AtomicReference<ServerRequest> forwarded = new AtomicReference<>();
        GatewayCookieFilterFunctions.stripGatewayCookies().filter(ServerRequest.create(servletRequest, List.of()),
                request -> {
                    forwarded.set(request);
                    return ServerResponse.ok().build();
                });
        return forwarded.get();
    }

    @Test
    void gatewayCookiesAreRemovedTheBackendsOwnKept() throws Exception {
        ServerRequest forwarded = forward("GATEWAY_SSO=ey.jwt.sig; JSESSIONID=vaadin; GTWYSESSIONID=gw",
                "XSRF-TOKEN=x;  theme=dark ;;");

        assertThat(forwarded.headers().header("Cookie")).containsExactly("JSESSIONID=vaadin; theme=dark");
    }

    @Test
    void onlyGatewayCookiesOrNoneMeansNoCookieHeader() throws Exception {
        assertThat(forward("GATEWAY_SSO=a; GTWYSESSIONID=b").headers().header("Cookie")).isEmpty();
        assertThat(forward().headers().header("Cookie")).isEmpty();
        assertThat(forward("flag").headers().header("Cookie")).containsExactly("flag");
    }

    @Test
    void filterSupplierExposesTheFunction() {
        assertThat(new GatewayCookieFilterFunctions.FilterSupplier().get()).isNotEmpty();
    }
}
