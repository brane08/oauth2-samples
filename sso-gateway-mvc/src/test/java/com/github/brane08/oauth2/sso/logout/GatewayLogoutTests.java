package com.github.brane08.oauth2.sso.logout;

import org.junit.jupiter.api.Test;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.oauth2.client.InMemoryOAuth2AuthorizedClientService;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClient;
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.registration.InMemoryClientRegistrationRepository;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.OAuth2AccessToken;
import org.springframework.security.oauth2.core.OAuth2RefreshToken;
import org.springframework.security.oauth2.core.oidc.OidcIdToken;
import org.springframework.security.oauth2.core.oidc.user.DefaultOidcUser;
import org.springframework.test.web.client.MockRestServiceServer;
import org.springframework.web.client.RestClient;

import java.time.Instant;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.content;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.header;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.method;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.requestTo;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withStatus;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withSuccess;

class GatewayLogoutTests {

    private static final GatewayLogoutProperties PROPERTIES = new GatewayLogoutProperties(
            "https://auth.example.local:8077/connect/logout", "https://auth.example.local:8077/oauth2/revoke",
            "/home", "client-oidc");

    private final ClientRegistration registration = ClientRegistration.withRegistrationId("client-oidc")
            .clientId("gw").clientSecret("s3cret")
            .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
            .redirectUri("{baseUrl}/login/oauth2/code/{registrationId}")
            .authorizationUri("https://auth/authorize").tokenUri("https://auth/token")
            .build();
    private final InMemoryOAuth2AuthorizedClientService clients =
            new InMemoryOAuth2AuthorizedClientService(new InMemoryClientRegistrationRepository(registration));
    private final RestClient.Builder builder = RestClient.builder();
    private final MockRestServiceServer server = MockRestServiceServer.bindTo(builder).build();
    private final AuthorizedClientRevokingLogoutHandler handler =
            new AuthorizedClientRevokingLogoutHandler(clients, builder.build(), PROPERTIES);

    private static MockHttpServletRequest publicRequest() {
        MockHttpServletRequest request = new MockHttpServletRequest("POST", "/logout");
        request.setScheme("https");
        request.setServerName("sso.example.local");
        request.setServerPort(8040);
        return request;
    }

    private OAuth2AuthorizedClient store(String user, boolean withRefresh) {
        OAuth2AuthorizedClient client = new OAuth2AuthorizedClient(registration, user,
                new OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER, "at", Instant.now(), Instant.now().plusSeconds(60)),
                withRefresh ? new OAuth2RefreshToken("rt-" + user, Instant.now()) : null);
        clients.saveAuthorizedClient(client, new TestingAuthenticationToken(user, null));
        return client;
    }

    @Test
    void logoutRevokesTheRefreshTokenAndForgetsTheClient() {
        store("user1", true);
        server.expect(requestTo(PROPERTIES.revocationUri())).andExpect(method(HttpMethod.POST))
                .andExpect(header("Authorization", "Basic Z3c6czNjcmV0"))
                .andExpect(content().formData(new org.springframework.util.LinkedMultiValueMap<>(Map.of(
                        "token", java.util.List.of("rt-user1"), "token_type_hint", java.util.List.of("refresh_token")))))
                .andRespond(withSuccess());

        handler.logout(publicRequest(), new MockHttpServletResponse(), new TestingAuthenticationToken("user1", null));

        server.verify();
        assertThat((Object) clients.loadAuthorizedClient("client-oidc", "user1")).isNull();
    }

    @Test
    void failedRevocationStillForgetsTheClient() {
        store("user1", true);
        server.expect(requestTo(PROPERTIES.revocationUri())).andRespond(withStatus(HttpStatus.SERVICE_UNAVAILABLE));

        handler.logout(publicRequest(), new MockHttpServletResponse(), new TestingAuthenticationToken("user1", null));

        assertThat((Object) clients.loadAuthorizedClient("client-oidc", "user1")).isNull();
    }

    @Test
    void nothingToRevokeWithoutAClientARefreshTokenOrAUser() {
        handler.logout(publicRequest(), new MockHttpServletResponse(), null);
        handler.logout(publicRequest(), new MockHttpServletResponse(), new TestingAuthenticationToken("nobody", null));
        store("user2", false);
        handler.logout(publicRequest(), new MockHttpServletResponse(), new TestingAuthenticationToken("user2", null));

        server.verify();   // no revocation request
        assertThat((Object) clients.loadAuthorizedClient("client-oidc", "user2")).isNull();
    }

    @Test
    void oidcUserIsSentToTheEndSessionEndpointWithItsIdToken() throws Exception {
        OidcIdToken idToken = new OidcIdToken("id.token.value", Instant.now(), Instant.now().plusSeconds(60), Map.of("sub", "user1"));
        Authentication oidc = new OAuth2AuthenticationToken(
                new DefaultOidcUser(AuthorityUtils.createAuthorityList("ROLE_USER"), idToken), java.util.List.of(), "client-oidc");
        MockHttpServletResponse response = new MockHttpServletResponse();

        new OidcEndSessionLogoutSuccessHandler(PROPERTIES).onLogoutSuccess(publicRequest(), response, oidc);

        assertThat(response.getRedirectedUrl()).isEqualTo("https://auth.example.local:8077/connect/logout"
                + "?id_token_hint=id.token.value&post_logout_redirect_uri=https://sso.example.local:8040/home");
    }

    @Test
    void withoutAnIdTokenTheBrowserGoesStraightHome() throws Exception {
        MockHttpServletResponse preAuth = new MockHttpServletResponse();
        new OidcEndSessionLogoutSuccessHandler(PROPERTIES).onLogoutSuccess(publicRequest(), preAuth,
                new TestingAuthenticationToken("user1", null));
        MockHttpServletResponse anonymous = new MockHttpServletResponse();
        new OidcEndSessionLogoutSuccessHandler(PROPERTIES).onLogoutSuccess(publicRequest(), anonymous, null);

        assertThat(preAuth.getRedirectedUrl()).isEqualTo("https://sso.example.local:8040/home");
        assertThat(anonymous.getRedirectedUrl()).isEqualTo("https://sso.example.local:8040/home");
    }
}
