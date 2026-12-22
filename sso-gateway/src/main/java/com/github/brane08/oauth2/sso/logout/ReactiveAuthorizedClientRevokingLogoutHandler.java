package com.github.brane08.oauth2.sso.logout;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClient;
import org.springframework.security.oauth2.client.ReactiveOAuth2AuthorizedClientService;
import org.springframework.security.web.server.WebFilterExchange;
import org.springframework.security.web.server.authentication.logout.ServerLogoutHandler;
import org.springframework.web.reactive.function.BodyInserters;
import org.springframework.web.reactive.function.client.WebClient;
import reactor.core.publisher.Mono;

/**
 * On logout, revokes the user's refresh token at the auth server and forgets the stored
 * authorized client. Revocation is best effort: a failure is logged and the logout completes.
 */
public class ReactiveAuthorizedClientRevokingLogoutHandler implements ServerLogoutHandler {

    private static final Logger LOG = LoggerFactory.getLogger(ReactiveAuthorizedClientRevokingLogoutHandler.class);

    private final ReactiveOAuth2AuthorizedClientService authorizedClientService;
    private final WebClient webClient;
    private final GatewayLogoutProperties properties;

    public ReactiveAuthorizedClientRevokingLogoutHandler(ReactiveOAuth2AuthorizedClientService authorizedClientService,
                                                         WebClient webClient, GatewayLogoutProperties properties) {
        this.authorizedClientService = authorizedClientService;
        this.webClient = webClient;
        this.properties = properties;
    }

    @Override
    public Mono<Void> logout(WebFilterExchange exchange, Authentication authentication) {
        if (authentication == null) {
            return Mono.empty();
        }
        String registrationId = properties.registrationId();
        String user = authentication.getName();
        return authorizedClientService.<OAuth2AuthorizedClient>loadAuthorizedClient(registrationId, user)
                .flatMap(client -> revoke(client, user)
                        .then(authorizedClientService.removeAuthorizedClient(registrationId, user)));
    }

    private Mono<Void> revoke(OAuth2AuthorizedClient client, String user) {
        if (client.getRefreshToken() == null) {
            return Mono.empty();
        }
        var registration = client.getClientRegistration();
        return webClient.post().uri(properties.revocationUri())
                .headers(headers -> headers.setBasicAuth(registration.getClientId(), registration.getClientSecret()))
                .body(BodyInserters.fromFormData("token", client.getRefreshToken().getTokenValue())
                        .with("token_type_hint", "refresh_token"))
                .retrieve()
                .toBodilessEntity()
                .then()
                .onErrorResume(ex -> {
                    LOG.warn("Could not revoke the refresh token of {} at logout: {}", user, ex.getMessage());
                    return Mono.empty();
                });
    }
}
