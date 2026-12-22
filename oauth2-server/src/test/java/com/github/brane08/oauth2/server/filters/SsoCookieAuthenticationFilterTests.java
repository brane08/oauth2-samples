package com.github.brane08.oauth2.server.filters;

import com.github.brane08.oauth2.server.config.SecurityConfig;
import com.github.brane08.oauth2.server.config.SkipUrlHttpRequestCache;
import com.github.brane08.oauth2.sso.assertion.PemKeys;
import com.github.brane08.oauth2.sso.assertion.SsoAssertionIssuer;
import com.github.brane08.oauth2.sso.assertion.SsoAssertionVerifier;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.core.io.ClassPathResource;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.authentication.SimpleUrlAuthenticationSuccessHandler;
import org.springframework.security.web.authentication.session.ChangeSessionIdAuthenticationStrategy;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;

import java.time.Clock;
import java.time.Duration;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Unit tests for the filter's {@code use-redirect-in-filter=true} mode and its
 * pass-through branches (the MockMvc tests cover the default mode).
 */
class SsoCookieAuthenticationFilterTests {

    private static final String GATEWAY = "https://gw.example";

    private final SecurityConfig matchers = new SecurityConfig();
    private final SsoAssertionIssuer assertions = new SsoAssertionIssuer(
            PemKeys.privateKey(new ClassPathResource("sso-assertion-test.key")),
            "sso-gateway", "oauth2-server", Duration.ofSeconds(60), Clock.systemUTC());
    private final SsoAssertionVerifier verifier = new SsoAssertionVerifier(
            PemKeys.publicKey(new ClassPathResource("sso-assertion-test.pub")),
            "sso-gateway", "oauth2-server", Clock.systemUTC());
    private final AuthenticationManager manager = auth -> {
        if ("good".equals(auth.getPrincipal())) {
            return new TestingAuthenticationToken("good", null, "USER");
        }
        throw new BadCredentialsException("unknown");
    };

    @AfterEach
    void clearContext() {
        SecurityContextHolder.clearContext();
    }

    private SsoCookieAuthenticationFilter filter(boolean redirectInFilter) {
        return new SsoCookieAuthenticationFilter(manager, verifier, new HttpSessionSecurityContextRepository(),
                new ChangeSessionIdAuthenticationStrategy(), new SimpleUrlAuthenticationSuccessHandler("/done"),
                new SkipUrlHttpRequestCache(), matchers.staticResourcesMatcher(), matchers.publicPathMatcher(),
                matchers.oauth2ProtectedMatcher(), GATEWAY, redirectInFilter);
    }

    private static MockHttpServletRequest request(String method, String uri) {
        MockHttpServletRequest request = new MockHttpServletRequest(method, uri);
        request.setServletPath(uri);
        return request;
    }

    @Test
    void htmlRequestWithoutCookieIsRedirectedToGateway() throws Exception {
        MockHttpServletRequest request = request("GET", "/oauth2/authorize");
        request.addHeader("Accept", "text/html");
        MockHttpServletResponse response = new MockHttpServletResponse();
        MockFilterChain chain = new MockFilterChain();

        filter(true).doFilter(request, response, chain);

        assertThat(response.getStatus()).isEqualTo(302);
        assertThat(response.getHeader("Location")).isEqualTo(GATEWAY + "?sso_continue=1");
        assertThat(chain.getRequest()).as("chain stops").isNull();
    }

    @Test
    void redirectLoopIsStopped() throws Exception {
        MockHttpServletRequest request = request("GET", "/oauth2/authorize");
        request.addParameter("sso_continue", "3");
        request.addHeader("Accept", "text/html");
        MockHttpServletResponse response = new MockHttpServletResponse();

        filter(true).doFilter(request, response, new MockFilterChain());

        assertThat(response.getStatus()).isEqualTo(503);
        assertThat(response.getContentAsString()).contains("sso_loop_detected");
    }

    @Test
    void nonHtmlRequestWithoutCookieGets401() throws Exception {
        // only Accept: text/html counts as a browser request
        MockHttpServletRequest request = request("GET", "/oauth2/authorize");
        request.addHeader("Accept", "application/json");
        MockHttpServletResponse response = new MockHttpServletResponse();

        filter(true).doFilter(request, response, new MockFilterChain());

        assertThat(response.getStatus()).isEqualTo(401);
        assertThat(response.getContentAsString()).contains("unauthorized");

        // no Accept header at all: also an API client, never a redirect
        MockHttpServletResponse noAccept = new MockHttpServletResponse();
        filter(true).doFilter(request("GET", "/oauth2/authorize"), noAccept, new MockFilterChain());
        assertThat(noAccept.getStatus()).isEqualTo(401);
    }

    @Test
    void validCookieOnTokenEndpointAuthenticatesAndContinuesChain() throws Exception {
        MockHttpServletRequest request = request("POST", "/oauth2/token");
        request.setCookies(new Cookie("GATEWAY_SSO", assertions.issue("good")));
        MockFilterChain chain = new MockFilterChain();

        filter(true).doFilter(request, new MockHttpServletResponse(), chain);

        assertThat(chain.getRequest()).isNotNull();
        assertThat(SecurityContextHolder.getContext().getAuthentication().getName()).isEqualTo("good");
    }

    @Test
    void invalidCookieClearsContextAndContinuesChain() throws Exception {
        MockHttpServletRequest request = request("POST", "/oauth2/token");
        request.setCookies(new Cookie("GATEWAY_SSO", assertions.issue("bad")));
        MockFilterChain chain = new MockFilterChain();

        filter(true).doFilter(request, new MockHttpServletResponse(), chain);

        assertThat(chain.getRequest()).isNotNull();
        assertThat(SecurityContextHolder.getContext().getAuthentication()).isNull();
    }

    @Test
    void rawSsoTokenCookieIsIgnored() throws Exception {
        MockHttpServletRequest request = request("POST", "/oauth2/token");
        request.setCookies(new Cookie("SSO_TOKEN", "good"));
        MockFilterChain chain = new MockFilterChain();

        filter(false).doFilter(request, new MockHttpServletResponse(), chain);

        assertThat(chain.getRequest()).isNotNull();
        assertThat(SecurityContextHolder.getContext().getAuthentication()).isNull();
    }

    @Test
    void alreadyAuthenticatedUserIsPassedThrough() throws Exception {
        SecurityContextHolder.getContext().setAuthentication(new TestingAuthenticationToken("someone", null, "USER"));
        MockHttpServletRequest request = request("GET", "/oauth2/authorize");
        MockFilterChain chain = new MockFilterChain();

        filter(true).doFilter(request, new MockHttpServletResponse(), chain);

        assertThat(chain.getRequest()).isNotNull();
    }

    @Test
    void staticPublicAndUnprotectedPathsAreSkipped() throws Exception {
        for (String uri : new String[]{"/app/main.js", "/.well-known/openid-configuration", "/some/page"}) {
            MockFilterChain chain = new MockFilterChain();
            MockHttpServletResponse response = new MockHttpServletResponse();
            filter(true).doFilter(request("GET", uri), response, chain);
            assertThat(chain.getRequest()).as(uri).isNotNull();
            assertThat(response.getStatus()).as(uri).isEqualTo(200);
        }
    }

    @Test
    void unauthenticatedOrAnonymousUserNamedContextIsNotTreatedAsLoggedIn() throws Exception {
        TestingAuthenticationToken notAuthenticated = new TestingAuthenticationToken("someone", null);
        notAuthenticated.setAuthenticated(false);
        TestingAuthenticationToken anonymousNamed = new TestingAuthenticationToken("anonymousUser", null, "ROLE_ANONYMOUS");

        for (TestingAuthenticationToken existing : new TestingAuthenticationToken[]{notAuthenticated, anonymousNamed}) {
            SecurityContextHolder.getContext().setAuthentication(existing);
            MockHttpServletRequest request = request("GET", "/oauth2/authorize");
            request.addHeader("Accept", "text/html");
            MockHttpServletResponse response = new MockHttpServletResponse();

            filter(true).doFilter(request, response, new MockFilterChain());

            assertThat(response.getStatus()).as(existing.getName()).isEqualTo(302);
        }
    }

    @Test
    void unsignedUsernameCookieCountsAsMissing() throws Exception {
        MockHttpServletRequest request = request("GET", "/oauth2/authorize");
        request.addHeader("Accept", "text/html");
        request.setCookies(new Cookie("GATEWAY_SSO", "good"));
        MockHttpServletResponse response = new MockHttpServletResponse();
        MockFilterChain chain = new MockFilterChain();

        filter(true).doFilter(request, response, chain);

        assertThat(response.getStatus()).isEqualTo(302);
        assertThat(response.getHeader("Location")).isEqualTo(GATEWAY + "?sso_continue=1");
        assertThat(SecurityContextHolder.getContext().getAuthentication()).isNull();
    }

    @Test
    void gatewayCookieWithoutValueCountsAsMissing() throws Exception {
        MockHttpServletRequest request = request("GET", "/oauth2/authorize");
        request.addHeader("Accept", "text/html");
        request.setCookies(new Cookie("GATEWAY_SSO", null));
        MockHttpServletResponse response = new MockHttpServletResponse();

        filter(true).doFilter(request, response, new MockFilterChain());

        assertThat(response.getStatus()).isEqualTo(302);
    }
}
