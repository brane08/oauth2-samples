package com.github.brane08.oauth2.sso.web;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.authentication.preauth.PreAuthenticatedAuthenticationToken;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;

import static org.assertj.core.api.Assertions.assertThat;

class PingPreAuthenticationFilterTests {

    private final PingPreAuthenticationFilter filter =
            new PingPreAuthenticationFilter(new HttpSessionSecurityContextRepository());

    @AfterEach
    void clear() {
        SecurityContextHolder.clearContext();
    }

    @Test
    void pingHeaderAuthenticatesAndPersistsContext() throws Exception {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/mvc/page");
        request.addHeader(PingPreAuthenticationFilter.PING_USER_HEADER, "alice");
        MockFilterChain chain = new MockFilterChain();

        filter.doFilter(request, new MockHttpServletResponse(), chain);

        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        assertThat(auth).isInstanceOf(PreAuthenticatedAuthenticationToken.class);
        assertThat(auth.getName()).isEqualTo("alice");
        assertThat(auth.isAuthenticated()).isTrue();
        assertThat(auth.getAuthorities()).extracting("authority").containsExactly("ROLE_USER");
        SecurityContext saved = (SecurityContext) request.getSession()
                .getAttribute(HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY);
        assertThat(saved.getAuthentication().getName()).isEqualTo("alice");
        assertThat(chain.getRequest()).isNotNull();
    }

    @Test
    void blankOrMissingHeaderLeavesRequestUnauthenticated() throws Exception {
        for (String value : new String[]{null, "", "   "}) {
            MockHttpServletRequest request = new MockHttpServletRequest("GET", "/mvc/page");
            if (value != null) {
                request.addHeader(PingPreAuthenticationFilter.PING_USER_HEADER, value);
            }
            MockFilterChain chain = new MockFilterChain();
            filter.doFilter(request, new MockHttpServletResponse(), chain);

            assertThat(SecurityContextHolder.getContext().getAuthentication()).isNull();
            assertThat(request.getSession(false)).isNull();
            assertThat(chain.getRequest()).isNotNull();
        }
    }

    @Test
    void existingAuthenticationIsNotReplaced() throws Exception {
        SecurityContextHolder.getContext().setAuthentication(new TestingAuthenticationToken("bob", null, "USER"));
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/mvc/page");
        request.addHeader(PingPreAuthenticationFilter.PING_USER_HEADER, "alice");

        filter.doFilter(request, new MockHttpServletResponse(), new MockFilterChain());

        assertThat(SecurityContextHolder.getContext().getAuthentication().getName()).isEqualTo("bob");
    }

    @Test
    void anonymousAuthenticationIsReplaced() throws Exception {
        SecurityContextHolder.getContext().setAuthentication(new AnonymousAuthenticationToken("k", "anon",
                AuthorityUtils.createAuthorityList("ROLE_ANONYMOUS")));
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/mvc/page");
        request.addHeader(PingPreAuthenticationFilter.PING_USER_HEADER, "alice");

        filter.doFilter(request, new MockHttpServletResponse(), new MockFilterChain());

        assertThat(SecurityContextHolder.getContext().getAuthentication().getName()).isEqualTo("alice");
    }

    @Test
    void unauthenticatedTokenInContextIsReplaced() throws Exception {
        TestingAuthenticationToken notAuthenticated = new TestingAuthenticationToken("bob", null);
        notAuthenticated.setAuthenticated(false);
        SecurityContextHolder.getContext().setAuthentication(notAuthenticated);
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/mvc/page");
        request.addHeader(PingPreAuthenticationFilter.PING_USER_HEADER, "alice");

        filter.doFilter(request, new MockHttpServletResponse(), new MockFilterChain());

        assertThat(SecurityContextHolder.getContext().getAuthentication().getName()).isEqualTo("alice");
    }
}
