package com.github.brane08.oauth2.sso.config;

import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.json.JsonMapper;
import com.github.brane08.oauth2.sso.assertion.SsoAssertionProperties;
import com.github.brane08.oauth2.sso.assertion.SsoAssertions;
import com.github.brane08.oauth2.sso.web.SsoCookieTransformationFilter;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.reactive.EnableWebFluxSecurity;
import org.springframework.security.config.web.server.SecurityWebFiltersOrder;
import org.springframework.security.config.web.server.ServerHttpSecurity;
import org.springframework.security.jackson.SecurityJacksonModules;
import org.springframework.security.oauth2.client.jackson.OAuth2ClientJacksonModule;
import org.springframework.security.oauth2.jwt.ReactiveJwtDecoder;
import org.springframework.security.oauth2.jwt.JwtValidators;
import org.springframework.security.oauth2.jwt.NimbusReactiveJwtDecoder;
import org.springframework.security.web.server.SecurityWebFilterChain;
import org.springframework.security.web.server.authentication.RedirectServerAuthenticationSuccessHandler;
import org.springframework.security.web.server.context.WebSessionServerSecurityContextRepository;
import org.springframework.security.web.server.csrf.CookieServerCsrfTokenRepository;
import org.springframework.security.web.server.savedrequest.ServerRequestCache;
import org.springframework.security.web.server.savedrequest.WebSessionServerRequestCache;
import org.springframework.security.web.server.util.matcher.ServerWebExchangeMatcher;
import org.springframework.security.web.server.util.matcher.ServerWebExchangeMatchers;
import tools.jackson.databind.json.JsonMapper;

import java.net.URI;
import java.util.List;

@Configuration
@EnableWebFluxSecurity
@EnableConfigurationProperties(SsoAssertionProperties.class)
public class ClientSecurityConfig {

    private final ServerWebExchangeMatcher staticResourcesMatcher;

    public ClientSecurityConfig(ServerWebExchangeMatcher staticResourcesMatcher) {
        this.staticResourcesMatcher = staticResourcesMatcher;
    }

    /** Signs the GATEWAY_SSO assertion the auth server trusts; fails startup without a shared secret. */
    @Bean
    SsoAssertions ssoAssertions(SsoAssertionProperties properties) {
        return new SsoAssertions(properties);
    }

    @Bean
    public SecurityWebFilterChain filterChain(ServerHttpSecurity http, ServerRequestCache requestCache,
                                              ReactiveJwtDecoder jwtDecoder, SsoAssertions ssoAssertions) {
        var contextRepo = new WebSessionServerSecurityContextRepository();
        var csrfRepo = CookieServerCsrfTokenRepository.withHttpOnlyFalse();
        csrfRepo.setCookiePath("/");
        var successHandler = new RedirectServerAuthenticationSuccessHandler();
        successHandler.setRequestCache(requestCache);
        successHandler.setLocation(URI.create("/")); // fallback if no saved request
        // @formatter:off
        http
			.csrf(csrf -> csrf.csrfTokenRepository(csrfRepo))
			.securityContextRepository(contextRepo)
			.requestCache(rc -> rc.requestCache(requestCache))
			.addFilterBefore(new SsoCookieTransformationFilter(ssoAssertions), SecurityWebFiltersOrder.AUTHENTICATION)
			.authorizeExchange(ae -> ae
				.pathMatchers("/actuator/**", "/logout", "/oauth2/**","/about", "/home", "default.html").permitAll()
				.matchers(staticResourcesMatcher).permitAll()
				.pathMatchers(HttpMethod.OPTIONS, "/**").permitAll()
				.anyExchange().authenticated())
			.oauth2Login(o2l -> o2l.authenticationSuccessHandler(successHandler))
			.oauth2Client(Customizer.withDefaults())
			.oauth2ResourceServer(o2r -> o2r.jwt(jwt -> jwt.jwtDecoder(jwtDecoder)));
		// @formatter:on
        return http.build();
    }

    @Bean
    public ServerRequestCache requestCache() {
        var cache = new WebSessionServerRequestCache();
        return cache;
    }

    @Bean("securityObjectMapper")
    public ObjectMapper securityObjectMapper() {
        ClassLoader classLoader = ClientSecurityConfig.class.getClassLoader();
        return JsonMapper.builder()
                .addModules(SecurityJacksonModules.getModules(classLoader))
                .addModule(new OAuth2ClientJacksonModule())
                .build();
    }

    @Bean
    ReactiveJwtDecoder jwtDecoder() {
        var issuer = "https://auth.example.local:8077";
        var decoder = NimbusReactiveJwtDecoder.withJwkSetUri(issuer + "/oauth2/jwks").build();
        decoder.setJwtValidator(JwtValidators.createDefaultWithIssuer(issuer));
        return decoder;
    }
}
