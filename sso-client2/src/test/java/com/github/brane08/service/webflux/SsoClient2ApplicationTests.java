package com.github.brane08.service.webflux;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.ApplicationContext;
import org.springframework.test.web.reactive.server.WebTestClient;

import static org.springframework.security.test.web.reactive.server.SecurityMockServerConfigurers.mockJwt;
import static org.springframework.security.test.web.reactive.server.SecurityMockServerConfigurers.springSecurity;

@SpringBootTest
class SsoClient2ApplicationTests {

    @Autowired
    ApplicationContext context;

    WebTestClient client;

    @BeforeEach
    void setUp() {
        client = WebTestClient.bindToApplicationContext(context).apply(springSecurity()).configureClient().build();
    }

    @Test
    void apiRequiresBearerToken() {
        client.get().uri("/api").exchange().expectStatus().isUnauthorized();
    }

    @Test
    void healthIsOpenForTheContainerHealthcheck() {
        client.get().uri("/actuator/health").exchange().expectStatus().isOk();
    }

    @Test
    void apiAnswersAuthenticatedCaller() {
        client.mutateWith(mockJwt()).get().uri("/api").exchange()
                .expectStatus().isOk()
                .expectBody()
                .jsonPath("$.status").isEqualTo(true)
                .jsonPath("$.source").isEqualTo("App2");
    }

    @Test
    void noSessionCookieIsIssued() {
        client.mutateWith(mockJwt()).get().uri("/api").exchange()
                .expectHeader().doesNotExist("Set-Cookie");
    }
}
