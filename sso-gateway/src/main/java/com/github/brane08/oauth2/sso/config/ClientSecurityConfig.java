package com.github.brane08.oauth2.sso.config;

import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.json.JsonMapper;
import com.github.brane08.oauth2.sso.assertion.SsoAssertionProperties;
import com.github.brane08.oauth2.sso.logout.GatewayLogoutProperties;
import org.springframework.http.MediaType;
import org.springframework.security.oauth2.server.resource.web.server.BearerTokenServerAuthenticationEntryPoint;
import org.springframework.security.web.server.DelegatingServerAuthenticationEntryPoint;
import org.springframework.security.web.server.ServerAuthenticationEntryPoint;
import org.springframework.security.web.server.authentication.RedirectServerAuthenticationEntryPoint;
import org.springframework.security.web.server.util.matcher.AndServerWebExchangeMatcher;
import org.springframework.security.web.server.util.matcher.MediaTypeServerWebExchangeMatcher;
import org.springframework.security.web.server.util.matcher.NegatedServerWebExchangeMatcher;
import java.util.Set;
import com.github.brane08.oauth2.sso.logout.ReactiveAuthorizedClientRevokingLogoutHandler;
import com.github.brane08.oauth2.sso.logout.ReactiveOidcEndSessionLogoutSuccessHandler;
import org.springframework.security.oauth2.client.ReactiveOAuth2AuthorizedClientService;
import org.springframework.security.web.server.authentication.logout.DelegatingServerLogoutHandler;
import org.springframework.security.web.server.authentication.logout.SecurityContextServerLogoutHandler;
import org.springframework.security.web.server.authentication.logout.WebSessionServerLogoutHandler;
import org.springframework.web.reactive.function.client.WebClient;
import com.github.brane08.oauth2.sso.assertion.SsoAssertionIssuer;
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
@EnableConfigurationProperties({SsoAssertionProperties.class, GatewayLogoutProperties.class})
public class ClientSecurityConfig {

    private final ServerWebExchangeMatcher staticResourcesMatcher;

    public ClientSecurityConfig(ServerWebExchangeMatcher staticResourcesMatcher) {
        this.staticResourcesMatcher = staticResourcesMatcher;
    }

    /** Signs the GATEWAY_SSO assertion the auth server trusts; fails startup without the private key. */
    @Bean
    SsoAssertionIssuer ssoAssertionIssuer(SsoAssertionProperties properties) {
        return new SsoAssertionIssuer(properties);
    }

    @Bean
    public SecurityWebFilterChain filterChain(ServerHttpSecurity http, ServerRequestCache requestCache,
                                              ReactiveJwtDecoder jwtDecoder, SsoAssertionIssuer ssoAssertionIssuer,
                                              ReactiveOAuth2AuthorizedClientService authorizedClientService,
                                              GatewayLogoutProperties logoutProperties) {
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
			.addFilterBefore(new SsoCookieTransformationFilter(ssoAssertionIssuer), SecurityWebFiltersOrder.AUTHENTICATION)
			.authorizeExchange(ae -> ae
				.pathMatchers("/actuator/**", "/logout", "/oauth2/**","/about", "/home", "default.html").permitAll()
				.matchers(staticResourcesMatcher).permitAll()
				.pathMatchers(HttpMethod.OPTIONS, "/**").permitAll()
				.anyExchange().authenticated())
			// browsers go to the OIDC login; API calls get 401 (reactive security would otherwise
			// fall back to the first default entry point, the login redirect, for every request)
			.exceptionHandling(eh -> eh.authenticationEntryPoint(authenticationEntryPoint()))
			.oauth2Login(o2l -> o2l.authenticationSuccessHandler(successHandler))
			// POST /logout (CSRF-protected): revoke + forget the tokens, drop the session, end the auth-server session
			.logout(logout -> logout
				.logoutHandler(new DelegatingServerLogoutHandler(
						new ReactiveAuthorizedClientRevokingLogoutHandler(authorizedClientService, WebClient.create(), logoutProperties),
						new SecurityContextServerLogoutHandler(), new WebSessionServerLogoutHandler()))
				.logoutSuccessHandler(new ReactiveOidcEndSessionLogoutSuccessHandler(logoutProperties)))
			.oauth2Client(Customizer.withDefaults())
			.oauth2ResourceServer(o2r -> o2r.jwt(jwt -> jwt.jwtDecoder(jwtDecoder)));
		// @formatter:on
        return http.build();
    }

    static ServerAuthenticationEntryPoint authenticationEntryPoint() {
        MediaTypeServerWebExchangeMatcher html = new MediaTypeServerWebExchangeMatcher(MediaType.TEXT_HTML,
                MediaType.APPLICATION_XHTML_XML);
        html.setIgnoredMediaTypes(Set.of(MediaType.ALL));
        ServerWebExchangeMatcher browser = new AndServerWebExchangeMatcher(html,
                new NegatedServerWebExchangeMatcher(exchange -> "XMLHttpRequest".equals(
                        exchange.getRequest().getHeaders().getFirst("X-Requested-With"))
                        ? ServerWebExchangeMatcher.MatchResult.match() : ServerWebExchangeMatcher.MatchResult.notMatch()));
        DelegatingServerAuthenticationEntryPoint entryPoint = new DelegatingServerAuthenticationEntryPoint(
                new DelegatingServerAuthenticationEntryPoint.DelegateEntry(browser,
                        new RedirectServerAuthenticationEntryPoint("/oauth2/authorization/client-oidc")));
        entryPoint.setDefaultEntryPoint(new BearerTokenServerAuthenticationEntryPoint());
        return entryPoint;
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
