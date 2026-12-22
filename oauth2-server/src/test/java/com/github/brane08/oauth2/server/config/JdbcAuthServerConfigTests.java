package com.github.brane08.oauth2.server.config;

import com.github.brane08.oauth2.server.TestInfra;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKMatcher;
import com.nimbusds.jose.jwk.JWKSelector;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.JwsHeader;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.token.JwtEncodingContext;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenCustomizer;
import org.springframework.test.context.ActiveProfiles;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

@SpringBootTest
@ActiveProfiles("test")
@Import(TestInfra.class)
class JdbcAuthServerConfigTests {

    // a plain instance: calling @Bean methods on the proxied bean would just return the cached singleton
    private final JdbcAuthServerConfig config = new JdbcAuthServerConfig(null, null, null);

    @Autowired
    OAuth2TokenCustomizer<JwtEncodingContext> jwtCustomizer;

    private static List<JWK> keys(JWKSource<SecurityContext> source) throws Exception {
        return source.get(new JWKSelector(new JWKMatcher.Builder().build()), null);
    }

    @Test
    void signingKeyIsPersistedOnceAndReloadedAfterwards(@TempDir Path dir) throws Exception {
        Path keyFile = dir.resolve("nested/jwt-key.json");

        List<JWK> created = keys(config.jwkSource(keyFile.toString()));
        assertThat(keyFile).exists();
        assertThat(Files.getPosixFilePermissions(keyFile)).extracting(Object::toString)
                .containsExactlyInAnyOrder("OWNER_READ", "OWNER_WRITE");

        List<JWK> reloaded = keys(config.jwkSource(keyFile.toString()));
        assertThat(reloaded.getFirst().toJSONString())
                .as("restarts keep the same key, so issued tokens stay valid")
                .isEqualTo(created.getFirst().toJSONString());
    }

    @Test
    void corruptSigningKeyFileFailsFast(@TempDir Path dir) throws Exception {
        Path keyFile = Files.writeString(dir.resolve("bad.json"), "not a jwk");

        assertThatThrownBy(() -> config.jwkSource(keyFile.toString()))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining(keyFile.toString());
    }

    private static JwtEncodingContext context(OAuth2TokenType type, String... authorities) {
        return JwtEncodingContext.with(JwsHeader.with(SignatureAlgorithm.RS256), JwtClaimsSet.builder().subject("user1"))
                .tokenType(type)
                .principal(new TestingAuthenticationToken("user1", null, authorities))
                .build();
    }

    @Test
    void userClaimIsAddedToAccessTokensOnly() {
        JwtEncodingContext access = context(OAuth2TokenType.ACCESS_TOKEN, "USER");
        jwtCustomizer.customize(access);
        assertThat(access.getClaims().build().getClaims()).containsEntry("user", "user1");

        JwtEncodingContext idToken = context(new OAuth2TokenType("id_token"), "USER");
        jwtCustomizer.customize(idToken);
        assertThat(idToken.getClaims().build().getClaims()).doesNotContainKeys("user", "roles");
    }

    @Test
    void rolesClaimCarriesUserRolesButNotFactorsOrScopes() {
        JwtEncodingContext access = context(OAuth2TokenType.ACCESS_TOKEN,
                "USER", "ROLE_ADMIN", "FACTOR_CAS", "SCOPE_openid", "USER");
        jwtCustomizer.customize(access);

        assertThat(access.getClaims().build().getClaimAsStringList("roles")).containsExactly("USER", "ADMIN");
    }

    @Test
    void noRolesClaimWhenPrincipalHasNoRoles() {
        // e.g. client_credentials, where the principal is the client itself
        JwtEncodingContext access = context(OAuth2TokenType.ACCESS_TOKEN, "FACTOR_CAS");
        jwtCustomizer.customize(access);

        assertThat(access.getClaims().build().getClaims()).doesNotContainKey("roles");
    }
}
