package com.github.brane08.oauth2.server;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Import;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.web.filter.ForwardedHeaderFilter;

import jakarta.servlet.http.HttpServletRequest;

import static org.assertj.core.api.Assertions.assertThat;

/** Boot registers ForwardedHeaderFilter from server.request.header.forwarded.* (strategy: framework). */
@SpringBootTest
@ActiveProfiles("test")
@Import(TestInfra.class)
class ForwardedHeadersTests {

    @Autowired
    FilterRegistrationBean<ForwardedHeaderFilter> forwardedHeaderFilter;

    private HttpServletRequest filter(MockHttpServletRequest request) throws Exception {
        MockFilterChain chain = new MockFilterChain();
        forwardedHeaderFilter.getFilter().doFilter(request, new MockHttpServletResponse(), chain);
        return (HttpServletRequest) chain.getRequest();
    }

    @Test
    void xForwardedHeadersAndPrefixAreApplied() throws Exception {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/oauth2/authorize");
        request.addHeader("X-Forwarded-Proto", "https");
        request.addHeader("X-Forwarded-Host", "auth.example.local");
        request.addHeader("X-Forwarded-Port", "443");
        request.addHeader("X-Forwarded-Prefix", "/uaa");

        HttpServletRequest forwarded = filter(request);

        assertThat(forwarded.getRequestURL().toString()).isEqualTo("https://auth.example.local/uaa/oauth2/authorize");
    }

    @Test
    void rfc7239ForwardedHeaderIsNotTrusted() throws Exception {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/oauth2/authorize");
        request.addHeader("Forwarded", "proto=https;host=evil.example");

        assertThat(filter(request).getServerName()).isEqualTo("localhost");
    }
}
