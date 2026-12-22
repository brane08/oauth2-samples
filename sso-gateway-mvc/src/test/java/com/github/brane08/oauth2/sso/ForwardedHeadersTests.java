package com.github.brane08.oauth2.sso;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.ApplicationContext;
import org.springframework.context.annotation.Import;
import org.springframework.core.env.Environment;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.web.filter.ForwardedHeaderFilter;

import static org.assertj.core.api.Assertions.assertThat;

/** strategy: web-server hands X-Forwarded-* to Tomcat's RemoteIpValve; no framework filter. */
@SpringBootTest
@ActiveProfiles("test")
@Import(TestInfra.class)
class ForwardedHeadersTests {

    @Autowired
    ApplicationContext context;

    @Autowired
    Environment env;

    @Test
    void webServerStrategyIsConfiguredWithoutFrameworkFilter() {
        assertThat(env.getProperty("server.request.header.forwarded.strategy")).isEqualTo("web-server");
        assertThat(env.getProperty("server.request.header.forwarded.naming")).isEqualTo("x-forwarded");
        assertThat(env.getProperty("server.forward-headers-strategy")).as("deprecated property removed").isNull();
        assertThat(context.getBeanNamesForType(ForwardedHeaderFilter.class)).isEmpty();
    }
}
