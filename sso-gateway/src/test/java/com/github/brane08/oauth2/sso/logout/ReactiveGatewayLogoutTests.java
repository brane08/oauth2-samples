package com.github.brane08.oauth2.sso.logout;

import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.mock.http.server.reactive.MockServerHttpRequest;
import org.springframework.mock.web.server.MockServerWebExchange;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.oauth2.client.InMemoryReactiveOAuth2AuthorizedClientService;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClient;
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.registration.InMemoryReactiveClientRegistrationRepository;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.OAuth2AccessToken;
import org.springframework.security.oauth2.core.OAuth2RefreshToken;
import org.springframework.security.oauth2.core.oidc.OidcIdToken;
import org.springframework.security.oauth2.core.oidc.user.DefaultOidcUser;
import org.springframework.security.web.server.WebFilterExchange;
import org.springframework.web.reactive.function.client.ClientRequest;
import org.springframework.web.reactive.function.client.ClientResponse;
import org.springframework.web.reactive.function.client.WebClient;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

class ReactiveGatewayLogoutTests {

    private static final GatewayLogoutProperties PROPERTIES = new GatewayLogoutProperties(
            "https://auth.example.local:8077/connect/logout", "https://auth.example.local:8077/oauth2/revoke",
            "/home", "client-oidc");

    private final ClientRegistration registration = ClientRegistration.withRegistrationId("client-oidc")
            .clientId("gw").clientSecret("s3cret")
            .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
            .redirectUri("{baseUrl}/login/oauth2/code/{registrationId}")
            .authorizationUri("https://auth/authorize").tokenUri("https://auth/token")
            .build();
    private final InMemoryReactiveOAuth2AuthorizedClientService clients =
            new InMemoryReactiveOAuth2AuthorizedClientService(new InMemoryReactiveClientRegistrationRepository(registration));
    private final List<ClientRequest> sent = new ArrayList<>();

    private ReactiveAuthorizedClientRevokingLogoutHandler handler(HttpStatus status) {
        WebClient webClient = WebClient.builder().exchangeFunction(request -> {
            sent.add(request);
            return Mono.just(ClientResponse.create(status).build());
        }).build();
        return new ReactiveAuthorizedClientRevokingLogoutHandler(clients, webClient, PROPERTIES);
    }

    private static WebFilterExchange exchange() {
        return new WebFilterExchange(MockServerWebExchange.from(
                MockServerHttpRequest.post("https://sso-flux.example.local:8041/logout").build()), ex -> Mono.empty());
    }

    private void store(String user, boolean withRefresh) {
        OAuth2AuthorizedClient client = new OAuth2AuthorizedClient(registration, user,
                new OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER, "at", Instant.now(), Instant.now().plusSeconds(60)),
                withRefresh ? new OAuth2RefreshToken("rt-" + user, Instant.now()) : null);
        StepVerifier.create(clients.saveAuthorizedClient(client, new TestingAuthenticationToken(user, null))).verifyComplete();
    }

    private void assertForgotten(String user) {
        StepVerifier.create(clients.loadAuthorizedClient("client-oidc", user)).verifyComplete();
    }

    @Test
    void logoutRevokesTheRefreshTokenAndForgetsTheClient() {
        store("user1", true);

        StepVerifier.create(handler(HttpStatus.OK).logout(exchange(), new TestingAuthenticationToken("user1", null)))
                .verifyComplete();

        assertThat(sent).singleElement().satisfies(request -> {
            assertThat(request.url().toString()).isEqualTo(PROPERTIES.revocationUri());
            assertThat(request.headers().getFirst("Authorization")).isEqualTo("Basic Z3c6czNjcmV0");
        });
        assertForgotten("user1");
    }

    @Test
    void failedRevocationStillForgetsTheClient() {
        store("user1", true);

        StepVerifier.create(handler(HttpStatus.SERVICE_UNAVAILABLE).logout(exchange(), new TestingAuthenticationToken("user1", null)))
                .verifyComplete();

        assertForgotten("user1");
    }

    @Test
    void nothingToRevokeWithoutAClientARefreshTokenOrAUser() {
        store("user2", false);
        var handler = handler(HttpStatus.OK);

        StepVerifier.create(handler.logout(exchange(), null)).verifyComplete();
        StepVerifier.create(handler.logout(exchange(), new TestingAuthenticationToken("nobody", null))).verifyComplete();
        StepVerifier.create(handler.logout(exchange(), new TestingAuthenticationToken("user2", null))).verifyComplete();

        assertThat(sent).isEmpty();
        assertForgotten("user2");
    }

    @Test
    void oidcUserIsSentToTheEndSessionEndpointOthersStraightHome() {
        OidcIdToken idToken = new OidcIdToken("id.token", Instant.now(), Instant.now().plusSeconds(60), Map.of("sub", "user1"));
        Authentication oidc = new OAuth2AuthenticationToken(
                new DefaultOidcUser(AuthorityUtils.createAuthorityList("ROLE_USER"), idToken), List.of(), "client-oidc");
        var handler = new ReactiveOidcEndSessionLogoutSuccessHandler(PROPERTIES);

        WebFilterExchange withIdToken = exchange();
        StepVerifier.create(handler.onLogoutSuccess(withIdToken, oidc)).verifyComplete();
        WebFilterExchange without = exchange();
        StepVerifier.create(handler.onLogoutSuccess(without, new TestingAuthenticationToken("u", null))).verifyComplete();
        WebFilterExchange anonymous = exchange();
        StepVerifier.create(handler.onLogoutSuccess(anonymous, null)).verifyComplete();

        assertThat(withIdToken.getExchange().getResponse().getHeaders().getLocation()).hasToString(
                "https://auth.example.local:8077/connect/logout?id_token_hint=id.token"
                        + "&post_logout_redirect_uri=https://sso-flux.example.local:8041/home");
        assertThat(without.getExchange().getResponse().getHeaders().getLocation())
                .hasToString("https://sso-flux.example.local:8041/home");
        assertThat(anonymous.getExchange().getResponse().getHeaders().getLocation())
                .hasToString("https://sso-flux.example.local:8041/home");
    }
}
