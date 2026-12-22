package com.github.brane08.oauth2.sso.config;

import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.json.JsonMapper;
import com.github.brane08.oauth2.sso.web.PingPreAuthenticationFilter;
import com.github.brane08.oauth2.sso.web.SsoCookieTransformationFilter;
import com.github.brane08.oauth2.sso.assertion.SsoAssertionProperties;
import com.github.brane08.oauth2.sso.logout.AuthorizedClientRevokingLogoutHandler;
import com.github.brane08.oauth2.sso.logout.GatewayLogoutProperties;
import com.github.brane08.oauth2.sso.logout.OidcEndSessionLogoutSuccessHandler;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientService;
import com.github.brane08.oauth2.sso.assertion.SsoAssertionIssuer;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.jackson.SecurityJacksonModules;
import org.springframework.security.oauth2.client.jackson.OAuth2ClientJacksonModule;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtValidators;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.AnonymousAuthenticationFilter;
import org.springframework.security.web.authentication.AuthenticationSuccessHandler;
import org.springframework.security.web.authentication.SavedRequestAwareAuthenticationSuccessHandler;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.security.web.context.SecurityContextRepository;
import org.springframework.security.web.csrf.CookieCsrfTokenRepository;
import org.springframework.security.web.savedrequest.HttpSessionRequestCache;
import org.springframework.security.web.savedrequest.RequestCache;
import org.springframework.security.web.util.matcher.RequestMatcher;
import org.springframework.web.client.RestClient;
import com.github.brane08.oauth2.sso.client.RestClientResourceRetriever;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.jwk.source.JWKSourceBuilder;
import com.nimbusds.jose.proc.SecurityContext;
import java.net.MalformedURLException;
import java.net.URI;
import org.springframework.web.filter.CorsFilter;

import java.util.List;

@Configuration(proxyBeanMethods = false)
@EnableWebSecurity
@EnableConfigurationProperties({SsoAssertionProperties.class, GatewayLogoutProperties.class})
public class ClientSecurityConfig {
    private final RequestMatcher staticResourcesMatcher;

    public ClientSecurityConfig(RequestMatcher staticResourcesMatcher) {
        this.staticResourcesMatcher = staticResourcesMatcher;
    }

    @Bean
    public SecurityFilterChain filterChain(HttpSecurity http,
                                           RequestCache requestCache,
                                           AuthenticationSuccessHandler successHandler,
                                           SecurityContextRepository contextRepository,
                                           JwtDecoder jwtDecoder,
                                           SsoCookieTransformationFilter ssoFilter,
                                           ObjectProvider<PingPreAuthenticationFilter> pingPreAuthFilterProvider,
                                           OAuth2AuthorizedClientService authorizedClientService,
                                           RestClient restClient,
                                           GatewayLogoutProperties logoutProperties) throws Exception {
        var csrfRepo = CookieCsrfTokenRepository.withHttpOnlyFalse();
        csrfRepo.setCookiePath("/");
        // @formatter:off
        http
            .cors(Customizer.withDefaults())
            .csrf(csrf -> csrf
                    .csrfTokenRepository(csrfRepo)
                    .ignoringRequestMatchers("/mvc/**", "/flux/**", "/vaadin/**", "/actuator/**"))
            .addFilterAfter(ssoFilter, CorsFilter.class)
            .securityContext(context -> context.securityContextRepository(contextRepository))
            .requestCache(rc -> rc.requestCache(requestCache))
            .authorizeHttpRequests(ae -> ae
                    .requestMatchers("/actuator/**", "/logout", "/oauth2/**","/about", "/home", "/default.html").permitAll()
                    .requestMatchers(staticResourcesMatcher).permitAll()
                    .requestMatchers(HttpMethod.OPTIONS, "/**").permitAll()
                    .anyRequest().authenticated())
            .oauth2Login(o2l -> o2l.successHandler(successHandler))
            // POST /logout (CSRF-protected): revoke + forget the tokens, then end the auth-server session
            .logout(logout -> logout
                    .addLogoutHandler(new AuthorizedClientRevokingLogoutHandler(authorizedClientService, restClient, logoutProperties))
                    .logoutSuccessHandler(new OidcEndSessionLogoutSuccessHandler(logoutProperties)))
            .oauth2Client(Customizer.withDefaults())
            .oauth2ResourceServer(o2r -> o2r.jwt(jwt -> jwt.decoder(jwtDecoder)));
        // @formatter:on
        PingPreAuthenticationFilter pingFilter = pingPreAuthFilterProvider.getIfAvailable();
        if (pingFilter != null) {
            http.addFilterBefore(pingFilter, AnonymousAuthenticationFilter.class);
        }
        return http.build();
    }

    @Bean
    public RequestCache requestCache() {
        return new HttpSessionRequestCache();
    }

    @Bean
    AuthenticationSuccessHandler successHandler(RequestCache requestCache) {
        var successHandler = new SavedRequestAwareAuthenticationSuccessHandler();
        successHandler.setRequestCache(requestCache);
        successHandler.setDefaultTargetUrl("/");
        successHandler.setUseReferer(true);
        successHandler.setAlwaysUseDefaultTargetUrl(false);
        return successHandler;
    }

    @Bean
    SecurityContextRepository contextRepository() {
        return new HttpSessionSecurityContextRepository();
    }

    @Bean("securityObjectMapper")
    public ObjectMapper securityObjectMapper() {
        ClassLoader classLoader = ClientSecurityConfig.class.getClassLoader();
        return JsonMapper.builder()
                .addModules(SecurityJacksonModules.getModules(classLoader))
                .addModule(new OAuth2ClientJacksonModule())
                .build();
    }

    /** Signs the GATEWAY_SSO assertion the auth server trusts; fails startup without the private key. */
    @Bean
    SsoAssertionIssuer ssoAssertionIssuer(SsoAssertionProperties properties) {
        return new SsoAssertionIssuer(properties);
    }

    @Bean
    public SsoCookieTransformationFilter ssoCookieFilter(SsoAssertionIssuer ssoAssertionIssuer) {
        return new SsoCookieTransformationFilter(ssoAssertionIssuer);
    }

    @Bean
    JwtDecoder jwtDecoder(RestClient restClient) throws MalformedURLException {
        var issuer = "https://auth.example.local:8077";
        JWKSource<SecurityContext> jwkSource = JWKSourceBuilder
                .<SecurityContext>create(URI.create(issuer + "/oauth2/jwks").toURL(), new RestClientResourceRetriever(restClient))
                .build();
        var decoder = NimbusJwtDecoder.withJwkSource(jwkSource).build();
        decoder.setJwtValidator(JwtValidators.createDefaultWithIssuer(issuer));
        return decoder;
    }
}
