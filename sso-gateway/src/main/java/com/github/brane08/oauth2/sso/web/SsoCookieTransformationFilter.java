package com.github.brane08.oauth2.sso.web;

import com.github.brane08.oauth2.sso.assertion.SsoAssertionIssuer;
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
 * short-lived, single-use assertion, issued afresh on every exchange that is not yet authenticated
 * here, so the one the browser carries to the auth server's login is always unused.
 */
public class SsoCookieTransformationFilter implements WebFilter {

    private static final Authentication ANONYMOUS_FALLBACK =
            new AnonymousAuthenticationToken("sso-filter", "anonymous", AuthorityUtils.createAuthorityList("ROLE_ANONYMOUS"));
    private static final String ORIGINAL_SSO_COOKIE = "SSO_TOKEN";
    private static final String SSO_TOKEN_HEADER = "X-SSO-Token";

    private final SsoAssertionIssuer ssoAssertionIssuer;

    public SsoCookieTransformationFilter(SsoAssertionIssuer ssoAssertionIssuer) {
        this.ssoAssertionIssuer = ssoAssertionIssuer;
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
                    issueAssertion(exchange);
                    return chain.filter(exchange);  // No request mutation needed
                });
    }

    private void issueAssertion(ServerWebExchange exchange) {
        String headerToken = exchange.getRequest().getHeaders().getFirst(SSO_TOKEN_HEADER);
        HttpCookie originalCookie = exchange.getRequest().getCookies().getFirst(ORIGINAL_SSO_COOKIE);
        String ssoUser = headerToken != null ? headerToken : (originalCookie != null ? originalCookie.getValue() : null);
        if (ssoUser == null || ssoUser.isBlank()) {
            return;
        }
        exchange.getResponse().addCookie(ResponseCookie.from(SsoAssertions.COOKIE_NAME, ssoAssertionIssuer.issue(ssoUser))
                .domain("example.local").path("/").httpOnly(true).secure(true).sameSite("Lax").maxAge(ssoAssertionIssuer.ttl()).build());
    }

    private boolean shouldSkip(ServerWebExchange exchange) {
        String path = exchange.getRequest().getURI().getPath();
        return exchange.getAttribute("sso_cookie_processed") != null ||
                exchange.getResponse().isCommitted() ||
                path.startsWith("/oauth2/") ||    // Skip auth flows
                path.startsWith("/login/");       // Skip login/callback
    }
}
