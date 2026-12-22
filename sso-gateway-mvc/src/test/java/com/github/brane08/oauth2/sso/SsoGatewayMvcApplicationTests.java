package com.github.brane08.oauth2.sso;

import com.github.brane08.oauth2.sso.assertion.PemKeys;
import com.github.brane08.oauth2.sso.assertion.SsoAssertionVerifier;
import org.springframework.core.io.ClassPathResource;
import com.github.brane08.oauth2.sso.client.MongoOAuth2AuthorizedClientService;
import org.mongodb.spring.session.MongoIndexedSessionRepository;
import org.mongodb.spring.session.MongoSession;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClient;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.core.OAuth2AccessToken;
import org.springframework.test.context.ActiveProfiles;

import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.WebApplicationContext;

import java.time.Instant;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers.springSecurity;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.cookie;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@ActiveProfiles("test")
@Import(TestInfra.class)
class SsoGatewayMvcApplicationTests {

    @Autowired
    MongoIndexedSessionRepository sessionRepository;

    @Autowired
    MongoOAuth2AuthorizedClientService authorizedClientService;

    @Autowired
    ClientRegistrationRepository clientRegistrations;

    @Autowired
    WebApplicationContext context;

    /** The auth server's side of the test key pair. */
    final SsoAssertionVerifier authServer = new SsoAssertionVerifier(
            PemKeys.publicKey(new ClassPathResource("sso-assertion-test.pub")), "sso-gateway", "oauth2-server",
            java.time.Clock.systemUTC());

    MockMvc mvc() {
        return MockMvcBuilders.webAppContextSetup(context).apply(springSecurity()).build();
    }

    @Test
    void contextLoads() {
    }

    @Test
    void publicPagesRenderWithoutLogin() throws Exception {
        mvc().perform(get("/home")).andExpect(status().isOk())
                .andExpect(content().string(containsString("gateway home page")))
                .andExpect(content().string(containsString("action=\"/logout\"")))
                .andExpect(content().string(containsString("name=\"_csrf\"")));
        mvc().perform(get("/about")).andExpect(status().isOk());
    }

    @Test
    void protectedRouteStartsOidcLogin() throws Exception {
        mvc().perform(get("/mvc/page").accept(MediaType.TEXT_HTML))
                .andExpect(status().isFound())
                .andExpect(redirectedUrl("/oauth2/authorization/client-oidc"));
    }

    @Test
    void logoutNeedsCsrfAndSendsAnOidcUserThroughTheAuthServer() throws Exception {
        mvc().perform(org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post("/logout"))
                .andExpect(status().isForbidden());

        var idToken = new org.springframework.security.oauth2.core.oidc.OidcIdToken("id-token", Instant.now(),
                Instant.now().plusSeconds(60), java.util.Map.of("sub", "user1"));
        var user = new org.springframework.security.oauth2.core.oidc.user.DefaultOidcUser(
                org.springframework.security.core.authority.AuthorityUtils.createAuthorityList("ROLE_USER"), idToken);
        mvc().perform(org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post("/logout")
                        .with(org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf())
                        .with(org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.authentication(
                                new org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken(
                                        user, user.getAuthorities(), "client-oidc"))))
                .andExpect(status().isFound())
                .andExpect(redirectedUrl("https://auth.example.local:8077/connect/logout?id_token_hint=id-token"
                        + "&post_logout_redirect_uri=http://localhost/home"));
    }

    @Test
    void ssoHeaderIsTurnedIntoGatewayCookieByTheSecurityChain() throws Exception {
        String assertion = mvc().perform(get("/home").header("X-SSO-Token", "user1"))
                .andExpect(status().isOk())
                .andExpect(cookie().maxAge("GATEWAY_SSO", 60))
                .andExpect(cookie().httpOnly("GATEWAY_SSO", true))
                .andExpect(cookie().secure("GATEWAY_SSO", true))
                .andReturn().getResponse().getCookie("GATEWAY_SSO").getValue();
        assertThat(authServer.verifyOnce(assertion)).as("a signed assertion for the SSO user").isEqualTo("user1");
    }

    @Test
    void pingHeaderIsIgnoredWithoutPingProfile() throws Exception {
        mvc().perform(get("/mvc/page").header("Sm_user", "alice").accept(MediaType.TEXT_HTML))
                .andExpect(status().isFound())
                .andExpect(redirectedUrl("/oauth2/authorization/client-oidc"));
    }

    @Test
    void sessionRoundTripsThroughMongo() {
        MongoSession session = sessionRepository.createSession();
        session.setAttribute("user", "alice");
        sessionRepository.save(session);

        MongoSession loaded = sessionRepository.findById(session.getId());
        assertThat(loaded).isNotNull();
        assertThat(loaded.<String>getAttribute("user")).isEqualTo("alice");

        sessionRepository.deleteById(session.getId());
        assertThat(sessionRepository.findById(session.getId())).isNull();
    }

    @Test
    void authorizedClientRoundTripsThroughMongo() {
        var registration = clientRegistrations.findByRegistrationId("client-oidc");
        Instant now = Instant.now();
        var token = new OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER, "token-123",
                now, now.plusSeconds(300), Set.of("openid"));
        var principal = new TestingAuthenticationToken("bob", null);

        authorizedClientService.saveAuthorizedClient(
                new OAuth2AuthorizedClient(registration, "bob", token), principal);

        OAuth2AuthorizedClient loaded = authorizedClientService.loadAuthorizedClient("client-oidc", "bob");
        assertThat(loaded).isNotNull();
        assertThat(loaded.getAccessToken().getTokenValue()).isEqualTo("token-123");
        assertThat(loaded.getAccessToken().getScopes()).containsExactly("openid");

        authorizedClientService.removeAuthorizedClient("client-oidc", "bob");
        assertThat((OAuth2AuthorizedClient) authorizedClientService.loadAuthorizedClient("client-oidc", "bob")).isNull();
    }

    @Test
    void dpopTokenWithRefreshTokenRoundTripsThroughMongo() {
        var registration = clientRegistrations.findByRegistrationId("client-oidc");
        Instant now = Instant.now().truncatedTo(java.time.temporal.ChronoUnit.MILLIS);
        var token = new OAuth2AccessToken(OAuth2AccessToken.TokenType.DPOP, "dpop-1", now, now.plusSeconds(300), Set.of("openid"));
        var refresh = new org.springframework.security.oauth2.core.OAuth2RefreshToken("refresh-1", now);
        var principal = new TestingAuthenticationToken("carol", null);

        authorizedClientService.saveAuthorizedClient(new OAuth2AuthorizedClient(registration, "carol", token, refresh), principal);
        OAuth2AuthorizedClient loaded = authorizedClientService.loadAuthorizedClient("client-oidc", "carol");

        assertThat(loaded.getAccessToken().getTokenType()).isEqualTo(OAuth2AccessToken.TokenType.DPOP);
        assertThat(loaded.getRefreshToken().getTokenValue()).isEqualTo("refresh-1");
        assertThat(loaded.getRefreshToken().getIssuedAt()).isEqualTo(now);
    }

    @Test
    void unknownClientLoadsAsNull() {
        assertThat((OAuth2AuthorizedClient) authorizedClientService.loadAuthorizedClient("client-oidc", "nobody")).isNull();
    }
}
