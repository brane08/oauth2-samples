package com.github.brane08.oauth2.sso.web;

import com.github.brane08.oauth2.sso.assertion.SsoAssertionProperties;
import com.github.brane08.oauth2.sso.assertion.SsoAssertions;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.core.context.SecurityContextHolder;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;

import static org.assertj.core.api.Assertions.assertThat;

class SsoCookieTransformationFilterTests {

    private static final Instant NOW = Instant.parse("2026-01-01T10:00:00Z");
    private static final SsoAssertionProperties PROPERTIES = new SsoAssertionProperties(
            "unit-test-secret-0123456789abcdefgh", "sso-gateway", "oauth2-server", Duration.ofMinutes(5));

    private final SsoAssertions assertions = at(NOW);
    private final SsoCookieTransformationFilter filter = new SsoCookieTransformationFilter(assertions);

    private static SsoAssertions at(Instant instant) {
        return new SsoAssertions(PROPERTIES, Clock.fixed(instant, ZoneOffset.UTC));
    }

    @AfterEach
    void clear() {
        SecurityContextHolder.clearContext();
    }

    private MockHttpServletResponse run(MockHttpServletRequest request) throws Exception {
        MockHttpServletResponse response = new MockHttpServletResponse();
        MockFilterChain chain = new MockFilterChain();
        filter.doFilter(request, response, chain);
        assertThat(chain.getRequest()).as("chain always continues").isNotNull();
        return response;
    }

    private String issuedFor(MockHttpServletRequest request) throws Exception {
        Cookie cookie = run(request).getCookie("GATEWAY_SSO");
        return cookie == null ? null : assertions.verify(cookie.getValue());
    }

    @Test
    void headerTokenBecomesASignedShortLivedGatewayCookie() throws Exception {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/mvc/page");
        request.addHeader("X-SSO-Token", "user1");

        Cookie cookie = run(request).getCookie("GATEWAY_SSO");

        assertThat(cookie).isNotNull();
        assertThat(cookie.getValue()).as("not the bare username").isNotEqualTo("user1");
        assertThat(assertions.verify(cookie.getValue())).isEqualTo("user1");
        assertThat(cookie.getMaxAge()).isEqualTo(300);
        assertThat(cookie.isHttpOnly()).isTrue();
        assertThat(cookie.getSecure()).isTrue();
        assertThat(cookie.getPath()).isEqualTo("/");
        assertThat(cookie.getDomain()).isEqualTo("example.local");
        assertThat(cookie.getAttribute("SameSite")).isEqualTo("None");
        assertThat(request.getAttribute("sso_cookie_processed")).isEqualTo(true);
    }

    @Test
    void originalSsoCookieIsTransformedWhenNoHeader() throws Exception {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/mvc/page");
        request.setCookies(new Cookie("SSO_TOKEN", "user2"));

        assertThat(issuedFor(request)).isEqualTo("user2");
    }

    @Test
    void headerWinsOverCookie() throws Exception {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/mvc/page");
        request.addHeader("X-SSO-Token", "from-header");
        request.setCookies(new Cookie("SSO_TOKEN", "from-cookie"));

        assertThat(issuedFor(request)).isEqualTo("from-header");
    }

    @Test
    void freshAssertionForTheSameUserIsLeftAlone() throws Exception {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/mvc/page");
        request.addHeader("X-SSO-Token", "user1");
        request.setCookies(new Cookie("GATEWAY_SSO", assertions.issue("user1")));

        assertThat(run(request).getCookie("GATEWAY_SSO")).isNull();
    }

    @Test
    void plainForgedStaleOrOtherUsersAssertionIsReplaced() throws Exception {
        String[] existing = {
                "user1",                                                  // the old, unsigned format
                at(NOW).issue("admin"),                                   // another user's assertion
                at(NOW.minusSeconds(151)).issue("user1"),                 // past half its lifetime
                new SsoAssertions(new SsoAssertionProperties("a-different-secret-0123456789abcdef",
                        "sso-gateway", "oauth2-server", Duration.ofMinutes(5))).issue("user1"),
                null
        };
        for (String value : existing) {
            MockHttpServletRequest request = new MockHttpServletRequest("GET", "/mvc/page");
            request.addHeader("X-SSO-Token", "user1");
            request.setCookies(new Cookie("GATEWAY_SSO", value));

            assertThat(issuedFor(request)).as(String.valueOf(value)).isEqualTo("user1");
        }
    }

    @Test
    void noOrBlankTokenMeansNoCookie() throws Exception {
        assertThat(run(new MockHttpServletRequest("GET", "/mvc/page")).getCookies()).isEmpty();

        MockHttpServletRequest blank = new MockHttpServletRequest("GET", "/mvc/page");
        blank.addHeader("X-SSO-Token", " ");
        assertThat(run(blank).getCookies()).isEmpty();

        MockHttpServletRequest otherCookie = new MockHttpServletRequest("GET", "/mvc/page");
        otherCookie.setCookies(new Cookie("OTHER", "x"));
        assertThat(run(otherCookie).getCookies()).isEmpty();
    }

    @Test
    void authenticatedUserIsNotReissuedACookie() throws Exception {
        SecurityContextHolder.getContext().setAuthentication(new TestingAuthenticationToken("u", null, "USER"));
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/mvc/page");
        request.addHeader("X-SSO-Token", "user1");

        assertThat(run(request).getCookie("GATEWAY_SSO")).isNull();
    }

    @Test
    void anonymousOrUnauthenticatedUserStillGetsCookie() throws Exception {
        TestingAuthenticationToken notAuthenticated = new TestingAuthenticationToken("u", null);
        notAuthenticated.setAuthenticated(false);
        for (var auth : new org.springframework.security.core.Authentication[]{notAuthenticated,
                new AnonymousAuthenticationToken("k", "anon", AuthorityUtils.createAuthorityList("ROLE_ANONYMOUS"))}) {
            SecurityContextHolder.getContext().setAuthentication(auth);
            MockHttpServletRequest request = new MockHttpServletRequest("GET", "/mvc/page");
            request.addHeader("X-SSO-Token", "user1");

            assertThat(issuedFor(request)).isEqualTo("user1");
        }
    }

    @Test
    void authFlowsPreflightAndAlreadyProcessedRequestsAreSkipped() throws Exception {
        MockHttpServletRequest oauth = new MockHttpServletRequest("GET", "/oauth2/authorization/client-oidc");
        MockHttpServletRequest login = new MockHttpServletRequest("GET", "/login/oauth2/code/client-oidc");
        MockHttpServletRequest options = new MockHttpServletRequest("OPTIONS", "/mvc/page");
        MockHttpServletRequest processed = new MockHttpServletRequest("GET", "/mvc/page");
        processed.setAttribute("sso_cookie_processed", true);

        for (MockHttpServletRequest request : new MockHttpServletRequest[]{oauth, login, options, processed}) {
            request.addHeader("X-SSO-Token", "user1");
            assertThat(run(request).getCookie("GATEWAY_SSO")).as(request.getRequestURI()).isNull();
        }
    }
}
