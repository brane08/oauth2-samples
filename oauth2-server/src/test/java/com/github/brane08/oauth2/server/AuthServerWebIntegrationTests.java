package com.github.brane08.oauth2.server;

import com.github.brane08.oauth2.sso.assertion.PemKeys;
import com.github.brane08.oauth2.sso.assertion.SsoAssertionIssuer;
import com.github.brane08.oauth2.sso.assertion.SsoAssertions;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.core.io.ClassPathResource;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.WebApplicationContext;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import java.nio.charset.StandardCharsets;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPrivateKey;
import java.time.Clock;
import java.time.Duration;
import java.util.Base64;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers.springSecurity;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Drives the authorization server through its real security filter chains with MockMvc.
 */
@SpringBootTest
@ActiveProfiles("test")
@Import(TestInfra.class)
class AuthServerWebIntegrationTests {

    private static final String CLIENT_ID = "2e8347f2-ccac-4d03-bc2c-cc733ec4da10";
    private static final String GATEWAY = "https://sso.example.local:8040";
    private static final String AUTHORIZE = "/oauth2/authorize?response_type=code&client_id=" + CLIENT_ID
            + "&scope=openid&state=xyz&redirect_uri=https://sso.example.local:8040/login/oauth2/code/client-oidc"
            + "&code_challenge=ngF5GsXcbwljx6u133FFr3Xht9xooA_DuaX_3QwODtc&code_challenge_method=S256";

    @Autowired
    WebApplicationContext context;

    /** Plays the gateway: holds the private half of the test key pair the server verifies with. */
    static final SsoAssertionIssuer GATEWAY_ISSUER = new SsoAssertionIssuer(
            PemKeys.privateKey(new ClassPathResource("sso-assertion-test.key")),
            "sso-gateway", "oauth2-server", Duration.ofSeconds(60), Clock.systemUTC());

    MockMvc mvc;

    @BeforeEach
    void setUp() {
        mvc = MockMvcBuilders.webAppContextSetup(context).apply(springSecurity()).build();
    }

    @Test
    void discoveryAndJwksArePublic() throws Exception {
        mvc.perform(get("/.well-known/openid-configuration"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.issuer").value("https://auth.example.local:8077"));
        mvc.perform(get("/oauth2/jwks"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.keys[0].kid").value("sas-jwt-key-id"));
    }

    @Test
    void unauthenticatedBrowserIsSentToGateway() throws Exception {
        mvc.perform(get(AUTHORIZE).accept(MediaType.TEXT_HTML))
                .andExpect(status().isFound())
                .andExpect(header().string(HttpHeaders.LOCATION, GATEWAY + "?sso_continue=1"));
    }

    @Test
    void retryCounterIsIncrementedAndLoopIsStopped() throws Exception {
        mvc.perform(get(AUTHORIZE + "&sso_continue=2").accept(MediaType.TEXT_HTML))
                .andExpect(status().isFound())
                .andExpect(header().string(HttpHeaders.LOCATION, GATEWAY + "?sso_continue=3"));
        mvc.perform(get(AUTHORIZE + "&sso_continue=3").accept(MediaType.TEXT_HTML))
                .andExpect(status().isServiceUnavailable())
                .andExpect(jsonPath("$.error").value("sso_loop_detected"));
        mvc.perform(get(AUTHORIZE + "&sso_continue=garbage").accept(MediaType.TEXT_HTML))
                .andExpect(header().string(HttpHeaders.LOCATION, GATEWAY + "?sso_continue=1"));
    }

    @Test
    void unauthenticatedApiCallsAreRejected() throws Exception {
        mvc.perform(get("/userinfo").accept(MediaType.APPLICATION_JSON))
                .andExpect(status().isUnauthorized());
        // non-OAuth paths go through the default chain, which shares the custom entry point
        mvc.perform(get("/some/page").accept(MediaType.APPLICATION_JSON))
                .andExpect(status().isUnauthorized())
                .andExpect(content().string(org.hamcrest.Matchers.containsString("unauthorized")));
        mvc.perform(get("/some/page").accept(MediaType.TEXT_HTML))
                .andExpect(status().isFound())
                .andExpect(header().string("Location", org.hamcrest.Matchers.containsString("sso_continue=1")));
    }

    @Test
    void gatewayCookieAuthenticatesAndResumesAuthorizeRequest() throws Exception {
        MockHttpSession session = new MockHttpSession();
        String originalId = session.getId();

        // the browser presents an existing (possibly attacker-planted) session id
        MvcResult result = mvc.perform(get(AUTHORIZE).session(session).accept(MediaType.TEXT_HTML)
                        .with(request -> {
                            request.setRequestedSessionId(originalId);
                            request.setRequestedSessionIdValid(true);
                            return request;
                        })
                        .cookie(gatewayCookie("user1")))
                .andExpect(status().isFound())
                .andReturn();

        assertThat(result.getResponse().getRedirectedUrl()).contains("/oauth2/authorize");
        MockHttpSession after = (MockHttpSession) result.getRequest().getSession(false);
        assertThat(after).isNotNull();
        assertThat(after.getId()).as("session id is rotated on login").isNotEqualTo(originalId);
        SecurityContext saved = (SecurityContext) after.getAttribute(
                HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY);
        assertThat(saved.getAuthentication().getName()).isEqualTo("user1");

        // the resumed authorize request now issues an authorization code to the client
        mvc.perform(get(AUTHORIZE).session(after).accept(MediaType.TEXT_HTML))
                .andExpect(status().isFound())
                .andExpect(header().string(HttpHeaders.LOCATION,
                        org.hamcrest.Matchers.startsWith("https://sso.example.local:8040/login/oauth2/code/client-oidc?code=")));
    }

    @Test
    void unknownUserCookieFallsBackToGatewayRedirect() throws Exception {
        mvc.perform(get(AUTHORIZE).accept(MediaType.TEXT_HTML).cookie(gatewayCookie("nobody")))
                .andExpect(status().isFound())
                .andExpect(header().string(HttpHeaders.LOCATION, GATEWAY + "?sso_continue=1"));
    }

    @Test
    void plainUsernameForgedOrForeignAssertionIsNotALogin() throws Exception {
        KeyPairGenerator rsa = KeyPairGenerator.getInstance("RSA");
        rsa.initialize(2048);
        SsoAssertionIssuer otherKey = new SsoAssertionIssuer((RSAPrivateKey) rsa.generateKeyPair().getPrivate(),
                "sso-gateway", "oauth2-server", Duration.ofSeconds(60), Clock.systemUTC());
        SsoAssertionIssuer otherAudience = new SsoAssertionIssuer(
                PemKeys.privateKey(new ClassPathResource("sso-assertion-test.key")),
                "sso-gateway", "another-service", Duration.ofSeconds(60), Clock.systemUTC());
        for (String value : new String[]{"user1", otherKey.issue("user1"), otherAudience.issue("user1")}) {
            mvc.perform(get(AUTHORIZE).accept(MediaType.TEXT_HTML).cookie(new Cookie("GATEWAY_SSO", value)))
                    .andExpect(status().isFound())
                    .andExpect(header().string(HttpHeaders.LOCATION, GATEWAY + "?sso_continue=1"));
            mvc.perform(get(AUTHORIZE).accept(MediaType.APPLICATION_JSON).cookie(new Cookie("GATEWAY_SSO", value)))
                    .andExpect(status().isUnauthorized());
        }
    }

    @Test
    void anAssertionLogsInOnlyOnce() throws Exception {
        Cookie cookie = gatewayCookie("user1");
        mvc.perform(get(AUTHORIZE).accept(MediaType.TEXT_HTML).cookie(cookie))
                .andExpect(status().isFound())
                .andExpect(header().string(HttpHeaders.LOCATION, org.hamcrest.Matchers.containsString("/oauth2/authorize")));

        // replayed in a fresh session (e.g. a captured cookie): back to the gateway for a new one
        mvc.perform(get(AUTHORIZE).accept(MediaType.TEXT_HTML).cookie(cookie))
                .andExpect(status().isFound())
                .andExpect(header().string(HttpHeaders.LOCATION, GATEWAY + "?sso_continue=1"));
    }

    private static Cookie gatewayCookie(String username) {
        return new Cookie(SsoAssertions.COOKIE_NAME, GATEWAY_ISSUER.issue(username));
    }

    @Test
    void clientCredentialsTokenIsIssuedAndIntrospectable() throws Exception {
        String basic = "Basic " + Base64.getEncoder()
                .encodeToString((CLIENT_ID + ":test-secret").getBytes(StandardCharsets.UTF_8));

        MvcResult tokenResult = mvc.perform(post("/oauth2/token")
                        .header(HttpHeaders.AUTHORIZATION, basic)
                        .param("grant_type", "client_credentials")
                        .param("scope", "profile"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.token_type").value("Bearer"))
                .andReturn();
        String accessToken = JsonMapper.builder().build()
                .readTree(tokenResult.getResponse().getContentAsString()).get("access_token").asString();

        // our token customizer adds a "user" claim to access tokens
        String payload = new String(Base64.getUrlDecoder().decode(accessToken.split("\\.")[1]), StandardCharsets.UTF_8);
        JsonNode claims = JsonMapper.builder().build().readTree(payload);
        assertThat(claims.get("user").asString()).isEqualTo(CLIENT_ID);

        mvc.perform(post("/oauth2/introspect")
                        .header(HttpHeaders.AUTHORIZATION, basic)
                        .param("token", accessToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.active").value(true))
                .andExpect(jsonPath("$.client_id").value(CLIENT_ID));

        mvc.perform(post("/oauth2/revoke")
                        .header(HttpHeaders.AUTHORIZATION, basic)
                        .param("token", accessToken))
                .andExpect(status().isOk());
        mvc.perform(post("/oauth2/introspect")
                        .header(HttpHeaders.AUTHORIZATION, basic)
                        .param("token", accessToken))
                .andExpect(jsonPath("$.active").value(false));
    }

    @Test
    void wrongClientSecretIsRejected() throws Exception {
        String basic = "Basic " + Base64.getEncoder()
                .encodeToString((CLIENT_ID + ":wrong").getBytes(StandardCharsets.UTF_8));
        mvc.perform(post("/oauth2/token")
                        .header(HttpHeaders.AUTHORIZATION, basic)
                        .param("grant_type", "client_credentials"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void callerWithoutAcceptHeaderGets401Json() throws Exception {
        mvc.perform(get("/userinfo"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error").value("unauthorized"));
    }

    @Test
    void authorizationCodeFlowIssuesAccessTokenWithUserRoles() throws Exception {
        // 1. SSO cookie logs user1 in, 2. resumed authorize request issues a code
        MvcResult login = mvc.perform(get(AUTHORIZE).accept(MediaType.TEXT_HTML)
                        .cookie(gatewayCookie("user1")))
                .andExpect(status().isFound()).andReturn();
        MockHttpSession session = (MockHttpSession) login.getRequest().getSession(false);
        String location = mvc.perform(get(AUTHORIZE).session(session).accept(MediaType.TEXT_HTML))
                .andExpect(status().isFound()).andReturn().getResponse().getRedirectedUrl();
        String code = org.springframework.web.util.UriComponentsBuilder.fromUriString(location).build()
                .getQueryParams().getFirst("code");

        // 3. the client exchanges the code with the PKCE verifier (S256 of it is the code_challenge above)
        String basic = "Basic " + Base64.getEncoder()
                .encodeToString((CLIENT_ID + ":test-secret").getBytes(StandardCharsets.UTF_8));
        MvcResult token = mvc.perform(post("/oauth2/token")
                        .header(HttpHeaders.AUTHORIZATION, basic)
                        .param("grant_type", "authorization_code")
                        .param("code", code)
                        .param("redirect_uri", "https://sso.example.local:8040/login/oauth2/code/client-oidc")
                        .param("code_verifier", "dBjftJeZ4CVP-mJ92K27uhbUJU1p1r_wW1gFWFOEjXk"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.id_token").exists())
                .andExpect(jsonPath("$.refresh_token").exists())
                .andReturn();

        JsonNode body = JsonMapper.builder().build().readTree(token.getResponse().getContentAsString());
        String payload = new String(Base64.getUrlDecoder().decode(body.get("access_token").asString().split("\\.")[1]),
                StandardCharsets.UTF_8);
        JsonNode claims = JsonMapper.builder().build().readTree(payload);
        assertThat(claims.get("sub").asString()).isEqualTo("user1");
        assertThat(claims.get("user").asString()).isEqualTo("user1");
        assertThat(claims.get("roles").toString()).isEqualTo("[\"USER\"]");

        // 4. the stored authorization (incl. the roles claim) can be read back: /userinfo,
        //    introspection and refresh all deserialize it
        String accessToken = body.get("access_token").asString();
        mvc.perform(get("/userinfo").header(HttpHeaders.AUTHORIZATION, "Bearer " + accessToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.sub").value("user1"));
        mvc.perform(post("/oauth2/introspect").header(HttpHeaders.AUTHORIZATION, basic).param("token", accessToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.active").value(true))
                .andExpect(jsonPath("$.roles[0]").value("USER"));
        mvc.perform(post("/oauth2/token").header(HttpHeaders.AUTHORIZATION, basic)
                        .param("grant_type", "refresh_token")
                        .param("refresh_token", body.get("refresh_token").asString()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.access_token").exists());
    }
}
