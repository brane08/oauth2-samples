package com.github.brane08.oauth2.sso.logout;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.MediaType;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClient;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientService;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.web.authentication.logout.LogoutHandler;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.util.MultiValueMap;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;

/**
 * On logout, revokes the user's refresh token at the auth server and forgets the stored
 * authorized client, so a new session (or the ping-preauth back channel) cannot reuse it.
 * Revocation is best effort: a failure is logged and the logout still completes.
 */
public class AuthorizedClientRevokingLogoutHandler implements LogoutHandler {

    private static final Logger LOG = LoggerFactory.getLogger(AuthorizedClientRevokingLogoutHandler.class);

    private final OAuth2AuthorizedClientService authorizedClientService;
    private final RestClient restClient;
    private final GatewayLogoutProperties properties;

    public AuthorizedClientRevokingLogoutHandler(OAuth2AuthorizedClientService authorizedClientService,
                                                 RestClient restClient, GatewayLogoutProperties properties) {
        this.authorizedClientService = authorizedClientService;
        this.restClient = restClient;
        this.properties = properties;
    }

    @Override
    public void logout(HttpServletRequest request, HttpServletResponse response, Authentication authentication) {
        if (authentication == null) {
            return;
        }
        String registrationId = properties.registrationId();
        OAuth2AuthorizedClient client = authorizedClientService.loadAuthorizedClient(registrationId, authentication.getName());
        if (client == null) {
            return;
        }
        if (client.getRefreshToken() != null) {
            revoke(client.getClientRegistration(), client.getRefreshToken().getTokenValue(), authentication.getName());
        }
        authorizedClientService.removeAuthorizedClient(registrationId, authentication.getName());
    }

    private void revoke(ClientRegistration registration, String refreshToken, String user) {
        MultiValueMap<String, String> form = new LinkedMultiValueMap<>();
        form.add("token", refreshToken);
        form.add("token_type_hint", "refresh_token");
        try {
            restClient.post().uri(properties.revocationUri())
                    .headers(headers -> headers.setBasicAuth(registration.getClientId(), registration.getClientSecret()))
                    .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                    .body(form)
                    .retrieve()
                    .toBodilessEntity();
        } catch (RestClientException ex) {
            LOG.warn("Could not revoke the refresh token of {} at logout: {}", user, ex.getMessage());
        }
    }
}
