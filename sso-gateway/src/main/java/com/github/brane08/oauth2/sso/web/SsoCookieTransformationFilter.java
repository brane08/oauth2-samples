package com.github.brane08.oauth2.sso.web;

import com.github.brane08.oauth2.sso.assertion.SsoAssertions;
import org.springframework.http.HttpCookie;
import org.springframework.http.ResponseCookie;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.core.context.ReactiveSecurityContextHolder;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.web.server.ServerWebExchange;
import org.springframework.web.server.WebFilter;
import org.springframework.web.server.WebFilterChain;
import reactor.core.publisher.Mono;

/**
 * Turns the identity the fronting SSO injects ({@code X-SSO-Token} header, or the {@code SSO_TOKEN}
 * cookie) into the {@value SsoAssertions#COOKIE_NAME} cookie the auth server trusts: a signed,
 * short-lived assertion, reissued when it is missing, invalid, for another user, or past half its
 * lifetime.
 */
public class SsoCookieTransformationFilter implements WebFilter {

    private static final Authentication ANONYMOUS_FALLBACK =
            new AnonymousAuthenticationToken("sso-filter", "anonymous", AuthorityUtils.createAuthorityList("ROLE_ANONYMOUS"));
    private static final String ORIGINAL_SSO_COOKIE = "SSO_TOKEN";
    private static final String SSO_TOKEN_HEADER = "X-SSO-Token";

    private final SsoAssertions ssoAssertions;

    public SsoCookieTransformationFilter(SsoAssertions ssoAssertions) {
        this.ssoAssertions = ssoAssertions;
    }

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, WebFilterChain chain) {
        if (shouldSkip(exchange)) {
            return chain.filter(exchange);
        }
        exchange.getAttributes().put("sso_cookie_processed", true);

        return ReactiveSecurityContextHolder.getContext()
                .mapNotNull(SecurityContext::getAuthentication)
                .defaultIfEmpty(ANONYMOUS_FALLBACK)
                .flatMap(auth -> {
                    if (auth.isAuthenticated() && !(auth instanceof AnonymousAuthenticationToken)) {
                        return chain.filter(exchange);
                    }
                    issueAssertionIfNeeded(exchange);
                    return chain.filter(exchange);  // No request mutation needed
                });
    }

    private void issueAssertionIfNeeded(ServerWebExchange exchange) {
        String headerToken = exchange.getRequest().getHeaders().getFirst(SSO_TOKEN_HEADER);
        HttpCookie originalCookie = exchange.getRequest().getCookies().getFirst(ORIGINAL_SSO_COOKIE);
        String ssoUser = headerToken != null ? headerToken : (originalCookie != null ? originalCookie.getValue() : null);
        if (ssoUser == null || ssoUser.isBlank()) {
            return;
        }
        HttpCookie existing = exchange.getRequest().getCookies().getFirst(SsoAssertions.COOKIE_NAME);
        if (existing != null && ssoAssertions.isFreshFor(existing.getValue(), ssoUser)) {
            return;
        }
        exchange.getResponse().addCookie(ResponseCookie.from(SsoAssertions.COOKIE_NAME, ssoAssertions.issue(ssoUser))
                .path("/").httpOnly(true).secure(true).sameSite("Lax").maxAge(ssoAssertions.ttl()).build());
    }

    private boolean shouldSkip(ServerWebExchange exchange) {
        String path = exchange.getRequest().getURI().getPath();
        return exchange.getAttribute("sso_cookie_processed") != null ||
                exchange.getResponse().isCommitted() ||
                path.startsWith("/oauth2/") ||    // Skip auth flows
                path.startsWith("/login/");       // Skip login/callback
    }
}
