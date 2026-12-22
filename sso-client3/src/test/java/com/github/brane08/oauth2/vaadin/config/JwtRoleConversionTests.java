package com.github.brane08.oauth2.vaadin.config;

import org.junit.jupiter.api.Test;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.jwt.Jwt;

import java.time.Instant;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

class JwtRoleConversionTests {

    private final Client3SecurityConfig config = new Client3SecurityConfig();

    private static Jwt jwt(Map<String, Object> claims) {
        Jwt.Builder builder = Jwt.withTokenValue("t").header("alg", "none").issuedAt(Instant.now())
                .expiresAt(Instant.now().plusSeconds(60)).subject("user1");
        claims.forEach(builder::claim);
        return builder.build();
    }

    /** Spring Security 7 also adds a FACTOR_BEARER authority; only roles/scopes come from the converter. */
    private static List<String> rolesAndScopes(Authentication auth) {
        return auth.getAuthorities().stream().map(a -> a.getAuthority()).filter(a -> !a.startsWith("FACTOR_")).toList();
    }

    @Test
    void tokenFromOurAuthServer_userClaimIsAPlainString() {
        // JdbcAuthServerConfig.jwtCustomizer() issues: "user": "<username>"
        Authentication auth = config.jwtAuthenticationConverter()
                .convert(jwt(Map.of("user", "user1", "scope", List.of("openid", "profile"))));

        assertThat(rolesAndScopes(auth)).containsExactlyInAnyOrder("SCOPE_openid", "SCOPE_profile");
    }

    @Test
    void rolesClaimFromOurAuthServerBecomesRoles() {
        // JdbcAuthServerConfig.jwtCustomizer() issues: "roles": ["USER", ...]
        Authentication auth = config.jwtAuthenticationConverter().convert(jwt(Map.of(
                "user", "user1", "roles", List.<Object>of("USER", "admin", " ", 7), "scope", List.of("openid"))));

        assertThat(rolesAndScopes(auth)).containsExactlyInAnyOrder("ROLE_USER", "ROLE_ADMIN", "SCOPE_openid");
    }

    @Test
    void rolesFromBothClaimsAreNotDuplicated() {
        Map<String, Object> user = Map.of("authorities", List.of(Map.of("role", "user")));
        Authentication auth = config.jwtAuthenticationConverter()
                .convert(jwt(Map.of("user", user, "roles", List.of("USER"))));

        assertThat(rolesAndScopes(auth)).containsExactly("ROLE_USER");
    }

    @Test
    void nonListRolesClaimIsIgnored() {
        assertThat(rolesAndScopes(config.jwtAuthenticationConverter().convert(jwt(Map.of("roles", "USER"))))).isEmpty();
    }

    @Test
    void nestedUserAuthoritiesBecomeRoles() {
        Map<String, Object> user = Map.of("authorities", List.of(Map.of("role", "user"), Map.of("role", "admin"), Map.of("other", "x")));
        Authentication auth = config.jwtAuthenticationConverter()
                .convert(jwt(Map.of("user", user, "scope", List.of("openid"))));

        assertThat(rolesAndScopes(auth))
                .containsExactlyInAnyOrder("ROLE_USER", "ROLE_ADMIN", "SCOPE_openid");
    }

    @Test
    void tokenWithoutUserOrScopeHasNoAuthorities() {
        assertThat(rolesAndScopes(config.jwtAuthenticationConverter().convert(jwt(Map.of("foo", "bar"))))).isEmpty();
        assertThat(rolesAndScopes(config.jwtAuthenticationConverter().convert(jwt(Map.of("user", Map.of("name", "x")))))).isEmpty();
    }
}
