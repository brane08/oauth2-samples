package com.github.brane08.oauth2.sso.web;

import com.github.brane08.oauth2.sso.assertion.SsoAssertionIssuer;
import com.github.brane08.oauth2.sso.assertion.SsoAssertions;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.filter.OncePerRequestFilter;
import org.springframework.web.util.WebUtils;

import java.io.IOException;

/**
 * Turns the identity the fronting SSO injects ({@code X-SSO-Token} header, or the {@code SSO_TOKEN}
 * cookie) into the {@value SsoAssertions#COOKIE_NAME} cookie the auth server trusts: a signed,
 * short-lived, single-use assertion, issued afresh on every request that is not yet authenticated
 * here, so the one the browser carries to the auth server's login is always unused.
 */
public class SsoCookieTransformationFilter extends OncePerRequestFilter {

    private static final String ORIGINAL_SSO_COOKIE = "SSO_TOKEN";
    private static final String SSO_TOKEN_HEADER = "X-SSO-Token";

    private final SsoAssertionIssuer ssoAssertionIssuer;

    public SsoCookieTransformationFilter(SsoAssertionIssuer ssoAssertionIssuer) {
        this.ssoAssertionIssuer = ssoAssertionIssuer;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response,
                                    FilterChain filterChain) throws ServletException, IOException {

        if (shouldSkip(request)) {
            filterChain.doFilter(request, response);
            return;
        }
        request.setAttribute("sso_cookie_processed", true);

        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        if (auth == null || !auth.isAuthenticated() || auth instanceof AnonymousAuthenticationToken) {
            issueAssertion(request, response);
        }
        filterChain.doFilter(request, response);
    }

    private void issueAssertion(HttpServletRequest request, HttpServletResponse response) {
        String ssoUser = getHeaderOrCookie(request);
        if (ssoUser == null || ssoUser.isBlank()) {
            return;
        }
        Cookie gatewayCookie = new Cookie(SsoAssertions.COOKIE_NAME, ssoAssertionIssuer.issue(ssoUser));
        gatewayCookie.setPath("/");
        gatewayCookie.setHttpOnly(true);
        gatewayCookie.setSecure(true);
        gatewayCookie.setDomain("example.local");
        gatewayCookie.setMaxAge((int) ssoAssertionIssuer.ttl().toSeconds());
        gatewayCookie.setAttribute("SameSite", "None");
        response.addCookie(gatewayCookie);
    }

    private String getHeaderOrCookie(HttpServletRequest request) {
        String headerToken = request.getHeader(SSO_TOKEN_HEADER);
        if (headerToken == null) {
            Cookie existingCookie = WebUtils.getCookie(request, ORIGINAL_SSO_COOKIE);
            if (existingCookie != null) {
                headerToken = existingCookie.getValue();
            }
        }
        return headerToken;
    }

    private boolean shouldSkip(HttpServletRequest request) {
        String path = request.getRequestURI();
        return request.getAttribute("sso_cookie_processed") != null ||
                "OPTIONS".equals(request.getMethod()) ||
                path.startsWith("/oauth2/") ||    // Skip auth flows
                path.startsWith("/login/");       // Skip login/callback
    }
}
