package com.github.brane08.oauth2.sso.client;

import com.github.brane08.oauth2.sso.assertion.SsoAssertions;
import jakarta.servlet.http.HttpServletRequest;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseCookie;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.client.OAuth2AuthorizationContext;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClient;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientProvider;
import org.springframework.security.oauth2.client.endpoint.OAuth2AccessTokenResponseClient;
import org.springframework.security.oauth2.client.endpoint.OAuth2AuthorizationCodeGrantRequest;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizationRequestResolver;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.endpoint.OAuth2AccessTokenResponse;
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationExchange;
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest;
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationResponse;
import org.springframework.security.web.authentication.preauth.PreAuthenticatedAuthenticationToken;
import org.springframework.web.client.RestClient;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;
import org.springframework.web.util.UriComponents;
import org.springframework.web.util.UriComponentsBuilder;

import java.net.URI;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.function.Function;
import java.util.function.Supplier;

/**
 * Obtains tokens for a user the fronting SSO already authenticated ({@code ping-preauth}), without
 * sending the browser through an OIDC login: the gateway runs the authorization-code flow (with
 * PKCE) itself, server to server, asserting the user to the auth server with a freshly signed
 * {@value SsoAssertions#COOKIE_NAME} assertion, then redeems the code at the token endpoint.
 *
 * <p>Applies only to {@link PreAuthenticatedAuthenticationToken} principals without a stored
 * client. Returns {@code null} when the auth server does not issue a code (e.g. unknown user), so
 * the request is relayed without a token and the backend rejects it.
 *
 * <p>The {@link RestClient} must not follow redirects or keep cookies: every flow carries only its
 * own auth-server session cookie, so concurrent users never share a session.
 */
public class SsoBackChannelAuthorizedClientProvider implements OAuth2AuthorizedClientProvider {

    private static final int MAX_HOPS = 5;
    private static final Logger LOG = LoggerFactory.getLogger(SsoBackChannelAuthorizedClientProvider.class);

    private final OAuth2AuthorizationRequestResolver authorizationRequestResolver;
    private final OAuth2AccessTokenResponseClient<OAuth2AuthorizationCodeGrantRequest> tokenResponseClient;
    private final RestClient restClient;
    private final Function<String, String> assertionIssuer;
    private final Supplier<HttpServletRequest> currentRequest;

    /** @param assertionIssuer username to signed assertion, e.g. {@code ssoAssertionIssuer::issue} */
    public SsoBackChannelAuthorizedClientProvider(OAuth2AuthorizationRequestResolver authorizationRequestResolver,
                                                  OAuth2AccessTokenResponseClient<OAuth2AuthorizationCodeGrantRequest> tokenResponseClient,
                                                  RestClient restClient,
                                                  Function<String, String> assertionIssuer) {
        this(authorizationRequestResolver, tokenResponseClient, restClient, assertionIssuer,
                SsoBackChannelAuthorizedClientProvider::currentServletRequest);
    }

    SsoBackChannelAuthorizedClientProvider(OAuth2AuthorizationRequestResolver authorizationRequestResolver,
                                           OAuth2AccessTokenResponseClient<OAuth2AuthorizationCodeGrantRequest> tokenResponseClient,
                                           RestClient restClient,
                                           Function<String, String> assertionIssuer,
                                           Supplier<HttpServletRequest> currentRequest) {
        this.authorizationRequestResolver = authorizationRequestResolver;
        this.tokenResponseClient = tokenResponseClient;
        this.restClient = restClient;
        this.assertionIssuer = assertionIssuer;
        this.currentRequest = currentRequest;
    }

    @Override
    public OAuth2AuthorizedClient authorize(OAuth2AuthorizationContext context) {
        ClientRegistration registration = context.getClientRegistration();
        Authentication principal = context.getPrincipal();
        if (context.getAuthorizedClient() != null
                || !(principal instanceof PreAuthenticatedAuthenticationToken)
                || !AuthorizationGrantType.AUTHORIZATION_CODE.equals(registration.getAuthorizationGrantType())) {
            return null;
        }
        HttpServletRequest request = currentRequest.get();
        if (request == null) {
            return null;
        }
        // the same request a browser login would send: state, PKCE, nonce, redirect_uri from the public host
        OAuth2AuthorizationRequest authorizationRequest =
                authorizationRequestResolver.resolve(request, registration.getRegistrationId());
        if (authorizationRequest == null) {
            return null;
        }

        String code = requestCode(authorizationRequest, principal.getName());
        if (code == null) {
            return null;
        }
        OAuth2AuthorizationResponse authorizationResponse = OAuth2AuthorizationResponse.success(code)
                .state(authorizationRequest.getState())
                .redirectUri(authorizationRequest.getRedirectUri())
                .build();
        OAuth2AccessTokenResponse tokens = tokenResponseClient.getTokenResponse(new OAuth2AuthorizationCodeGrantRequest(
                registration, new OAuth2AuthorizationExchange(authorizationRequest, authorizationResponse)));
        LOG.debug("Back-channel authorization for pre-authenticated user {} succeeded", principal.getName());
        return new OAuth2AuthorizedClient(registration, principal.getName(), tokens.getAccessToken(),
                tokens.getRefreshToken());
    }

    /** Follows the auth server's own redirects until it redirects to the client with a code. */
    private String requestCode(OAuth2AuthorizationRequest authorizationRequest, String username) {
        URI authorizationUri = URI.create(authorizationRequest.getAuthorizationRequestUri());
        Map<String, String> cookies = new LinkedHashMap<>();
        cookies.put(SsoAssertions.COOKIE_NAME, assertionIssuer.apply(username));
        URI next = authorizationUri;
        for (int hop = 0; hop < MAX_HOPS; hop++) {
            ResponseEntity<Void> response = restClient.get().uri(next)
                    .header(HttpHeaders.ACCEPT, "text/html")
                    .header(HttpHeaders.COOKIE, cookieHeader(cookies))
                    .retrieve()
                    .onStatus(status -> true, (req, res) -> { })   // inspect every status ourselves
                    .toBodilessEntity();
            response.getHeaders().getOrEmpty(HttpHeaders.SET_COOKIE).forEach(header -> {
                ResponseCookie cookie = parseSetCookie(header);
                if (cookie != null) {
                    cookies.put(cookie.getName(), cookie.getValue());
                }
            });
            URI location = response.getHeaders().getLocation();
            if (!response.getStatusCode().is3xxRedirection() || location == null) {
                LOG.warn("Back-channel authorization for {} stopped: {} from {}", username, response.getStatusCode(), next);
                return null;
            }
            location = next.resolve(location);
            if (location.toString().startsWith(authorizationRequest.getRedirectUri())) {
                return codeFrom(location, authorizationRequest.getState(), username);
            }
            if (!sameOrigin(location, authorizationUri)) {
                // e.g. back to the gateway with sso_continue: the auth server did not accept the user
                LOG.warn("Back-channel authorization for {} was not accepted (redirected to {})", username, location);
                return null;
            }
            next = location;
        }
        LOG.warn("Back-channel authorization for {} exceeded {} redirects", username, MAX_HOPS);
        return null;
    }

    private static String codeFrom(URI location, String expectedState, String username) {
        UriComponents components = UriComponentsBuilder.fromUri(location).build();
        String state = decode(components.getQueryParams().getFirst("state"));
        String code = decode(components.getQueryParams().getFirst("code"));
        if (code == null || !expectedState.equals(state)) {
            LOG.warn("Back-channel authorization for {} returned no code or a wrong state: {}", username,
                    components.getQueryParams().getFirst("error"));
            return null;
        }
        return code;
    }

    private static String decode(String value) {
        return value == null ? null : java.net.URLDecoder.decode(value, java.nio.charset.StandardCharsets.UTF_8);
    }

    private static boolean sameOrigin(URI a, URI b) {
        return a.getScheme().equalsIgnoreCase(b.getScheme()) && a.getHost().equalsIgnoreCase(b.getHost())
                && a.getPort() == b.getPort();
    }

    private static String cookieHeader(Map<String, String> cookies) {
        StringBuilder header = new StringBuilder();
        cookies.forEach((name, value) -> header.append(header.isEmpty() ? "" : "; ").append(name).append('=').append(value));
        return header.toString();
    }

    private static ResponseCookie parseSetCookie(String header) {
        String pair = header.split(";", 2)[0];
        int eq = pair.indexOf('=');
        if (eq <= 0) {
            return null;
        }
        return ResponseCookie.from(pair.substring(0, eq).trim(), pair.substring(eq + 1).trim()).build();
    }

    private static HttpServletRequest currentServletRequest() {
        return RequestContextHolder.getRequestAttributes() instanceof ServletRequestAttributes attributes
                ? attributes.getRequest() : null;
    }
}
