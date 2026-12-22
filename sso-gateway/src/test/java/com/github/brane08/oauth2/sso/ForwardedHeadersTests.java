package com.github.brane08.oauth2.sso;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.mock.http.server.reactive.MockServerHttpRequest;
import org.springframework.web.server.adapter.ForwardedHeaderTransformer;

import static org.assertj.core.api.Assertions.assertThat;

/** The transformer is Boot's, configured by server.request.header.forwarded.* in application.yml. */
@SpringBootTest(properties = "sso.assertion.secret=test-assertion-secret-0123456789abcdef")
@Import(TestInfra.class)
class ForwardedHeadersTests {

    @Autowired
    ForwardedHeaderTransformer transformer;

    @Test
    void xForwardedHeadersAndPrefixAreApplied() {
        ServerHttpRequest request = transformer.apply(MockServerHttpRequest.get("http://internal:8078/home")
                .header("X-Forwarded-Proto", "https")
                .header("X-Forwarded-Host", "sso.example.local")
                .header("X-Forwarded-Port", "443")
                .header("X-Forwarded-Prefix", "/gw")
                .build());

        assertThat(request.getURI().toString()).isEqualTo("https://sso.example.local/gw/home");
        assertThat(request.getHeaders().containsHeader("X-Forwarded-Host")).as("headers are consumed").isFalse();
    }

    @Test
    void rfc7239ForwardedHeaderIsNotTrusted() {
        ServerHttpRequest request = transformer.apply(MockServerHttpRequest.get("http://internal:8078/home")
                .header("Forwarded", "proto=https;host=evil.example")
                .build());

        assertThat(request.getURI().getHost()).isEqualTo("internal");
    }
}
