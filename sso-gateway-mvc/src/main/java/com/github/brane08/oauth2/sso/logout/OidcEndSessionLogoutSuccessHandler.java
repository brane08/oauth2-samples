package com.github.brane08.oauth2.sso.logout;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.security.web.authentication.logout.LogoutSuccessHandler;
import org.springframework.security.web.util.UrlUtils;
import org.springframework.web.util.UriComponentsBuilder;

import java.io.IOException;

/**
 * After the gateway session is gone, ends the user's session at the auth server too (OIDC
 * RP-initiated logout with the ID token as hint), which then redirects back to
 * {@code post-logout-path}. Without an ID token (ping-preauth: the edge owns the session) it
 * goes straight there.
 */
public class OidcEndSessionLogoutSuccessHandler implements LogoutSuccessHandler {

    private final GatewayLogoutProperties properties;

    public OidcEndSessionLogoutSuccessHandler(GatewayLogoutProperties properties) {
        this.properties = properties;
    }

    @Override
    public void onLogoutSuccess(HttpServletRequest request, HttpServletResponse response, Authentication authentication)
            throws IOException {
        // the public URL: forwarded headers are applied, so this is the edge's host, not the container's
        String postLogout = UriComponentsBuilder.fromUriString(UrlUtils.buildFullRequestUrl(request))
                .replacePath(request.getContextPath() + properties.postLogoutPath()).replaceQuery(null)
                .build().toUriString();
        String target = postLogout;
        if (authentication != null && authentication.getPrincipal() instanceof OidcUser user && user.getIdToken() != null) {
            target = UriComponentsBuilder.fromUriString(properties.endSessionUri())
                    .queryParam("id_token_hint", user.getIdToken().getTokenValue())
                    .queryParam("post_logout_redirect_uri", postLogout)
                    .encode().build().toUriString();
        }
        response.sendRedirect(target);
    }
}
