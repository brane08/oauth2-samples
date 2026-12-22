package com.github.brane08.oauth2.sso.logout;

import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.security.web.server.DefaultServerRedirectStrategy;
import org.springframework.security.web.server.ServerRedirectStrategy;
import org.springframework.security.web.server.WebFilterExchange;
import org.springframework.security.web.server.authentication.logout.ServerLogoutSuccessHandler;
import org.springframework.web.util.UriComponentsBuilder;
import reactor.core.publisher.Mono;

import java.net.URI;

/**
 * After the gateway session is gone, ends the user's session at the auth server too (OIDC
 * RP-initiated logout with the ID token as hint), which then redirects back to
 * {@code post-logout-path}; without an ID token it goes straight there.
 */
public class ReactiveOidcEndSessionLogoutSuccessHandler implements ServerLogoutSuccessHandler {

    private final GatewayLogoutProperties properties;
    private final ServerRedirectStrategy redirectStrategy = new DefaultServerRedirectStrategy();

    public ReactiveOidcEndSessionLogoutSuccessHandler(GatewayLogoutProperties properties) {
        this.properties = properties;
    }

    @Override
    public Mono<Void> onLogoutSuccess(WebFilterExchange exchange, Authentication authentication) {
        // the public URL: the forwarded-header transformer already rewrote the request URI
        String postLogout = UriComponentsBuilder.fromUri(exchange.getExchange().getRequest().getURI())
                .replacePath(properties.postLogoutPath()).replaceQuery(null).build().toUriString();
        String target = postLogout;
        if (authentication != null && authentication.getPrincipal() instanceof OidcUser user && user.getIdToken() != null) {
            target = UriComponentsBuilder.fromUriString(properties.endSessionUri())
                    .queryParam("id_token_hint", user.getIdToken().getTokenValue())
                    .queryParam("post_logout_redirect_uri", postLogout)
                    .encode().build().toUriString();
        }
        return redirectStrategy.sendRedirect(exchange.getExchange(), URI.create(target));
    }
}
