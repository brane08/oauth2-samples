package com.github.brane08.oauth2.sso.config;

import com.github.brane08.oauth2.sso.assertion.SsoAssertionIssuer;
import com.github.brane08.oauth2.sso.client.SsoBackChannelAuthorizedClientProvider;
import com.github.brane08.oauth2.sso.web.PingPreAuthenticationFilter;
import org.apache.hc.client5.http.config.RequestConfig;
import org.apache.hc.client5.http.impl.classic.HttpClients;
import org.apache.hc.client5.http.impl.io.PoolingHttpClientConnectionManagerBuilder;
import org.apache.hc.core5.util.Timeout;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Profile;
import org.springframework.http.client.HttpComponentsClientHttpRequestFactory;
import org.springframework.http.converter.FormHttpMessageConverter;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientManager;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientProvider;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientProviderBuilder;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientService;
import org.springframework.security.oauth2.client.endpoint.RestClientAuthorizationCodeTokenResponseClient;
import org.springframework.security.oauth2.client.endpoint.RestClientRefreshTokenTokenResponseClient;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.client.web.AuthenticatedPrincipalOAuth2AuthorizedClientRepository;
import org.springframework.security.oauth2.client.web.DefaultOAuth2AuthorizationRequestResolver;
import org.springframework.security.oauth2.client.web.DefaultOAuth2AuthorizedClientManager;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizationRequestRedirectFilter;
import org.springframework.security.oauth2.client.http.OAuth2ErrorResponseErrorHandler;
import org.springframework.security.oauth2.core.http.converter.OAuth2AccessTokenResponseHttpMessageConverter;
import org.springframework.security.web.context.SecurityContextRepository;
import org.springframework.web.client.RestClient;

/**
 * {@code ping-preauth}: the fronting SSO authenticates the user ({@link PingPreAuthenticationFilter});
 * the gateway then gets that user's tokens over the back channel
 * ({@link SsoBackChannelAuthorizedClientProvider}) so {@code TokenRelay} works as in the default mode.
 */
@Configuration(proxyBeanMethods = false)
@Profile("ping-preauth")
public class PingPreAuthSecurityConfig {

    @Bean
    public PingPreAuthenticationFilter pingPreAuthenticationFilter(SecurityContextRepository securityContextRepository) {
        return new PingPreAuthenticationFilter(securityContextRepository);
    }

    /** Used by TokenRelay: refreshes stored tokens, or obtains them over the back channel. */
    @Bean
    OAuth2AuthorizedClientManager authorizedClientManager(ClientRegistrationRepository clientRegistrations,
                                                          OAuth2AuthorizedClientService authorizedClientService,
                                                          PoolingHttpClientConnectionManagerBuilder connectionManagerBuilder,
                                                          SsoAssertionIssuer ssoAssertionIssuer) {
        RestClient backChannel = backChannelRestClient(connectionManagerBuilder);
        RestClient tokenEndpoint = tokenEndpointRestClient(backChannel);
        RestClientAuthorizationCodeTokenResponseClient tokenClient = new RestClientAuthorizationCodeTokenResponseClient();
        tokenClient.setRestClient(tokenEndpoint);

        OAuth2AuthorizedClientProvider provider = OAuth2AuthorizedClientProviderBuilder.builder()
                .refreshToken(refresh -> refresh.accessTokenResponseClient(refreshClient(tokenEndpoint)))
                .provider(new SsoBackChannelAuthorizedClientProvider(
                        new DefaultOAuth2AuthorizationRequestResolver(clientRegistrations,
                                OAuth2AuthorizationRequestRedirectFilter.DEFAULT_AUTHORIZATION_REQUEST_BASE_URI),
                        tokenClient, backChannel, ssoAssertionIssuer::issue))
                .build();
        DefaultOAuth2AuthorizedClientManager manager = new DefaultOAuth2AuthorizedClientManager(clientRegistrations,
                new AuthenticatedPrincipalOAuth2AuthorizedClientRepository(authorizedClientService));
        manager.setAuthorizedClientProvider(provider);
        return manager;
    }

    private static RestClientRefreshTokenTokenResponseClient refreshClient(RestClient restClient) {
        var client = new RestClientRefreshTokenTokenResponseClient();
        client.setRestClient(restClient);
        return client;
    }

    /** As Spring Security's token clients require: form requests, token responses, OAuth2 error bodies. */
    static RestClient tokenEndpointRestClient(RestClient backChannel) {
        return backChannel.mutate()
                .configureMessageConverters(converters -> converters
                        .addCustomConverter(new FormHttpMessageConverter())
                        .addCustomConverter(new OAuth2AccessTokenResponseHttpMessageConverter()))
                .defaultStatusHandler(new OAuth2ErrorResponseErrorHandler())
                .build();
    }

    /**
     * Trust store and pool as the gateway's other clients, but no redirect following and no cookie
     * store: the back channel reads each redirect itself and must never share auth-server sessions
     * between users.
     */
    static RestClient backChannelRestClient(PoolingHttpClientConnectionManagerBuilder connectionManagerBuilder) {
        var httpClient = HttpClients.custom()
                .setConnectionManager(connectionManagerBuilder.build())
                .setDefaultRequestConfig(RequestConfig.custom().setResponseTimeout(Timeout.ofSeconds(30)).build())
                .disableRedirectHandling()
                .disableCookieManagement()
                .build();
        return RestClient.builder()
                .requestFactory(new HttpComponentsClientHttpRequestFactory(httpClient))
                .build();
    }
}
