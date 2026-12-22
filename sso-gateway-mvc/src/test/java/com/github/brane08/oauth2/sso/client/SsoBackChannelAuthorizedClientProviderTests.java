package com.github.brane08.oauth2.sso.client;

import org.junit.jupiter.api.Test;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.oauth2.client.OAuth2AuthorizationContext;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClient;
import org.springframework.security.oauth2.client.endpoint.OAuth2AuthorizationCodeGrantRequest;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.registration.InMemoryClientRegistrationRepository;
import org.springframework.security.oauth2.client.web.DefaultOAuth2AuthorizationRequestResolver;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizationRequestResolver;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.OAuth2AccessToken;
import org.springframework.security.oauth2.core.endpoint.OAuth2AccessTokenResponse;
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest;
import org.springframework.security.oauth2.core.endpoint.PkceParameterNames;
import org.springframework.security.web.authentication.preauth.PreAuthenticatedAuthenticationToken;
import org.springframework.test.web.client.MockRestServiceServer;
import org.springframework.test.web.client.RequestMatcher;
import org.springframework.web.client.RestClient;
import org.springframework.web.util.UriComponentsBuilder;

import java.net.URI;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.header;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withStatus;

class SsoBackChannelAuthorizedClientProviderTests {

    private static final String AUTH = "https://auth.example.local:8077";
    private static final String REDIRECT_URI = "https://sso.example.local:8040/login/oauth2/code/client-oidc";

    private final ClientRegistration registration = ClientRegistration.withRegistrationId("client-oidc")
            .clientId("gateway").clientSecret("secret")
            .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
            .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
            .redirectUri("{baseUrl}/login/oauth2/code/{registrationId}")
            .scope("openid", "profile")
            .authorizationUri(AUTH + "/oauth2/authorize")
            .tokenUri(AUTH + "/oauth2/token")
            .jwkSetUri(AUTH + "/oauth2/jwks")
            .build();

    private static final OAuth2AuthorizationRequestResolver NO_REQUESTS = new OAuth2AuthorizationRequestResolver() {
        @Override
        public OAuth2AuthorizationRequest resolve(jakarta.servlet.http.HttpServletRequest request) {
            return null;
        }

        @Override
        public OAuth2AuthorizationRequest resolve(jakarta.servlet.http.HttpServletRequest request, String registrationId) {
            return null;
        }
    };

    private final RestClient.Builder builder = RestClient.builder();
    private final MockRestServiceServer server = MockRestServiceServer.bindTo(builder).ignoreExpectOrder(false).build();
    private final List<OAuth2AuthorizationCodeGrantRequest> grants = new ArrayList<>();
    private final MockHttpServletRequest browserRequest = gatewayRequest();

    private final SsoBackChannelAuthorizedClientProvider provider = new SsoBackChannelAuthorizedClientProvider(
            new DefaultOAuth2AuthorizationRequestResolver(new InMemoryClientRegistrationRepository(registration),
                    "/oauth2/authorization"),
            grant -> {
                grants.add(grant);
                return OAuth2AccessTokenResponse.withToken("access").tokenType(OAuth2AccessToken.TokenType.BEARER)
                        .expiresIn(300).refreshToken("refresh").build();
            },
            builder.build(),
            SsoBackChannelAuthorizedClientProviderTests::signed,
            () -> browserRequest);

    /** Stands in for SsoAssertions::issue: the cookie must carry the issuer's output, not the username. */
    private static String signed(String user) {
        return "signed." + user;
    }

    /** The request as the gateway sees it behind httpd: the public host builds the redirect_uri. */
    private static MockHttpServletRequest gatewayRequest() {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/mvc/");
        request.setScheme("https");
        request.setServerName("sso.example.local");
        request.setServerPort(8040);
        request.setSecure(true);
        return request;
    }

    private static Authentication preAuthenticated(String user) {
        return new PreAuthenticatedAuthenticationToken(user, "N/A", AuthorityUtils.createAuthorityList("ROLE_USER"));
    }

    private OAuth2AuthorizationContext context(Authentication principal) {
        return OAuth2AuthorizationContext.withClientRegistration(registration).principal(principal).build();
    }

    private static RequestMatcher authorizeRequest() {
        return request -> assertThat(request.getURI().toString()).startsWith(AUTH + "/oauth2/authorize?");
    }

    /** Answers the authorize request with a code for the state the provider sent. */
    private static org.springframework.test.web.client.ResponseCreator codeForRequestedState(String extra) {
        return request -> {
            String state = UriComponentsBuilder.fromUri(request.getURI()).build().getQueryParams().getFirst("state");
            HttpHeaders headers = new HttpHeaders();
            headers.setLocation(URI.create(REDIRECT_URI + "?code=the-code&state=" + state + extra));
            return withStatus(HttpStatus.FOUND).headers(headers).createResponse(request);
        };
    }

    private static org.springframework.test.web.client.ResponseCreator redirect(String location, String... setCookies) {
        HttpHeaders headers = new HttpHeaders();
        headers.setLocation(URI.create(location));
        for (String cookie : setCookies) {
            headers.add(HttpHeaders.SET_COOKIE, cookie);
        }
        return withStatus(HttpStatus.FOUND).headers(headers);
    }

    @Test
    void preAuthenticatedUserGetsTokensOverTheBackChannel() {
        AtomicReference<URI> resumed = new AtomicReference<>();
        // 1. the auth server authenticates from the signed GATEWAY_SSO assertion and resumes the request in its session
        server.expect(authorizeRequest())
                .andExpect(header(HttpHeaders.COOKIE, "GATEWAY_SSO=signed.user1"))
                .andRespond(request -> {
                    resumed.set(URI.create(request.getURI() + "&continue"));
                    return redirect(resumed.get().toString(), "AUTHSESSIONID=s1; Path=/; Secure; HttpOnly",
                            "broken-cookie").createResponse(request);
                });
        // 2. same session: the code is issued to the registered redirect_uri
        server.expect(request -> assertThat(request.getURI()).isEqualTo(resumed.get()))
                .andExpect(header(HttpHeaders.COOKIE, "GATEWAY_SSO=signed.user1; AUTHSESSIONID=s1"))
                .andRespond(codeForRequestedState(""));

        OAuth2AuthorizedClient client = provider.authorize(context(preAuthenticated("user1")));

        server.verify();
        assertThat(client).isNotNull();
        assertThat(client.getPrincipalName()).isEqualTo("user1");
        assertThat(client.getAccessToken().getTokenValue()).isEqualTo("access");
        assertThat(client.getRefreshToken().getTokenValue()).isEqualTo("refresh");

        OAuth2AuthorizationRequest sent = grants.getFirst().getAuthorizationExchange().getAuthorizationRequest();
        assertThat(sent.getRedirectUri()).isEqualTo(REDIRECT_URI);
        assertThat((String) sent.getAttribute(PkceParameterNames.CODE_VERIFIER)).as("PKCE").isNotBlank();
        assertThat(grants.getFirst().getAuthorizationExchange().getAuthorizationResponse().getCode()).isEqualTo("the-code");
    }

    @Test
    void onlyPreAuthenticatedPrincipalsWithoutAStoredClientAreHandled() {
        assertThat(provider.authorize(context(new TestingAuthenticationToken("user1", null, "ROLE_USER")))).isNull();

        OAuth2AuthorizedClient existing = new OAuth2AuthorizedClient(registration, "user1",
                new OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER, "t", null, null));
        assertThat(provider.authorize(OAuth2AuthorizationContext.withAuthorizedClient(existing)
                .principal(preAuthenticated("user1")).build())).isNull();

        ClientRegistration clientCredentials = ClientRegistration.withClientRegistration(registration)
                .authorizationGrantType(AuthorizationGrantType.CLIENT_CREDENTIALS).build();
        assertThat(provider.authorize(OAuth2AuthorizationContext.withClientRegistration(clientCredentials)
                .principal(preAuthenticated("user1")).build())).isNull();
        server.verify();   // no request was made
    }

    @Test
    void outsideARequestOrForAnUnknownRegistrationNothingHappens() {
        SsoBackChannelAuthorizedClientProvider noRequest = new SsoBackChannelAuthorizedClientProvider(
                NO_REQUESTS, grant -> null, builder.build(), SsoBackChannelAuthorizedClientProviderTests::signed, () -> null);
        assertThat(noRequest.authorize(context(preAuthenticated("user1")))).isNull();

        SsoBackChannelAuthorizedClientProvider noAuthorizationRequest = new SsoBackChannelAuthorizedClientProvider(
                NO_REQUESTS, grant -> null, builder.build(), SsoBackChannelAuthorizedClientProviderTests::signed, () -> browserRequest);
        assertThat(noAuthorizationRequest.authorize(context(preAuthenticated("user1")))).isNull();

        // the public constructor reads the current request from RequestContextHolder: none here
        assertThat(new SsoBackChannelAuthorizedClientProvider(NO_REQUESTS, grant -> null, builder.build(),
                SsoBackChannelAuthorizedClientProviderTests::signed)
                .authorize(context(preAuthenticated("user1")))).isNull();
    }

    @Test
    void unknownUserIsSentBackToTheGatewayAndGetsNoClient() {
        server.expect(authorizeRequest())
                .andRespond(redirect("https://sso.example.local:8040?sso_continue=1"));

        assertThat(provider.authorize(context(preAuthenticated("nobody")))).isNull();
        assertThat(grants).isEmpty();
    }

    @Test
    void nonRedirectResponsesStopTheFlow() {
        server.expect(authorizeRequest()).andRespond(withStatus(HttpStatus.BAD_REQUEST));
        assertThat(provider.authorize(context(preAuthenticated("user1")))).isNull();

        server.reset();
        server.expect(authorizeRequest()).andRespond(withStatus(HttpStatus.FOUND));   // 302 without Location
        assertThat(provider.authorize(context(preAuthenticated("user1")))).isNull();
        assertThat(grants).isEmpty();
    }

    @Test
    void wrongStateOrMissingCodeIsRejected() {
        server.expect(authorizeRequest()).andRespond(redirect(REDIRECT_URI + "?code=c&state=forged"));
        assertThat(provider.authorize(context(preAuthenticated("user1")))).isNull();

        server.reset();
        server.expect(authorizeRequest()).andRespond(redirect(REDIRECT_URI + "?error=access_denied"));
        assertThat(provider.authorize(context(preAuthenticated("user1")))).isNull();
        assertThat(grants).isEmpty();
    }

    @Test
    void endlessRedirectsOnTheAuthServerAreCutOff() {
        for (int i = 0; i < 5; i++) {
            server.expect(request -> assertThat(request.getURI().getHost()).isEqualTo("auth.example.local"))
                    .andRespond(redirect(AUTH + "/oauth2/authorize?loop=" + i));
        }

        assertThat(provider.authorize(context(preAuthenticated("user1")))).isNull();
        server.verify();
    }
}
