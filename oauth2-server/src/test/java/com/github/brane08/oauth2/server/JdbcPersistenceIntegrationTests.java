package com.github.brane08.oauth2.server;

import com.github.brane08.oauth2.server.service.JdbcOAuth2AuthorizationConsentService;
import com.github.brane08.oauth2.server.service.JdbcOAuth2AuthorizationService;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.dao.DataRetrievalFailureException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.authentication.DisabledException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.OAuth2AccessToken;
import org.springframework.security.oauth2.core.OAuth2RefreshToken;
import org.springframework.security.oauth2.core.endpoint.OAuth2ParameterNames;
import org.springframework.security.oauth2.core.oidc.OidcIdToken;
import org.springframework.security.oauth2.core.oidc.OidcScopes;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationCode;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationConsent;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.test.context.ActiveProfiles;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Exercises the JDBC-backed authorization-server stores against H2 (PostgreSQL mode)
 * loaded with schema/create.sql.
 */
@SpringBootTest
@ActiveProfiles("test")
@Import(TestInfra.class)
class JdbcPersistenceIntegrationTests {

    private static final String DEFAULT_CLIENT_ID = "2e8347f2-ccac-4d03-bc2c-cc733ec4da10";

    @Autowired
    RegisteredClientRepository clientRepository;

    @Autowired
    JdbcOAuth2AuthorizationService authorizationService;

    @Autowired
    JdbcOAuth2AuthorizationConsentService consentService;

    @Autowired
    UserDetailsService userDetailsService;

    @Autowired
    AuthenticationProvider ssoAuthProvider;

    @Autowired
    JdbcTemplate jdbcTemplate;

    // --- registered clients -------------------------------------------------------------

    @Test
    void defaultClientIsSeededAtStartup() {
        RegisteredClient client = clientRepository.findByClientId(DEFAULT_CLIENT_ID);

        assertThat(client).isNotNull();
        assertThat(client.getClientName()).isEqualTo("custom-sso-client");
        assertThat(client.getAuthorizationGrantTypes()).containsExactlyInAnyOrder(
                AuthorizationGrantType.AUTHORIZATION_CODE, AuthorizationGrantType.REFRESH_TOKEN,
                AuthorizationGrantType.CLIENT_CREDENTIALS);
        assertThat(client.getClientAuthenticationMethods()).containsExactly(ClientAuthenticationMethod.CLIENT_SECRET_BASIC);
        assertThat(client.getScopes()).containsExactlyInAnyOrder(OidcScopes.OPENID, OidcScopes.PROFILE);
        assertThat(client.getClientSettings().isRequireProofKey()).isTrue();
        assertThat(client.getTokenSettings().getAccessTokenTimeToLive()).hasHours(4);
        assertThat(client.getClientSecret()).startsWith("{bcrypt}");
    }

    @Test
    void registeredClientRoundTripAndUpdate() {
        RegisteredClient client = newClient();
        clientRepository.save(client);

        RegisteredClient loaded = clientRepository.findById(client.getId());
        assertThat(loaded).isNotNull();
        assertThat(loaded.getClientId()).isEqualTo(client.getClientId());
        assertThat(loaded.getAuthorizationGrantTypes()).contains(new AuthorizationGrantType("urn:custom:grant"));
        assertThat(loaded.getClientAuthenticationMethods()).containsExactlyInAnyOrder(
                ClientAuthenticationMethod.CLIENT_SECRET_POST, ClientAuthenticationMethod.NONE,
                new ClientAuthenticationMethod("custom_method"));
        assertThat(loaded.getRedirectUris()).containsExactly("https://client.example/cb");
        assertThat(loaded.getPostLogoutRedirectUris()).containsExactly("https://client.example/bye");

        // save() on an existing id takes the update path
        clientRepository.save(RegisteredClient.from(loaded).clientName("renamed").build());
        assertThat(clientRepository.findByClientId(client.getClientId()).getClientName()).isEqualTo("renamed");
    }

    @Test
    void unknownClientLookupsReturnNull() {
        assertThat(clientRepository.findById("missing")).isNull();
        assertThat(clientRepository.findByClientId("missing")).isNull();
    }

    @Test
    void clientLookupsRejectEmptyIds() {
        assertThatThrownBy(() -> clientRepository.findById("")).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> clientRepository.findByClientId("")).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> clientRepository.save(null)).isInstanceOf(IllegalArgumentException.class);
    }

    // --- authorizations -----------------------------------------------------------------

    @Test
    void authorizationRoundTripsWithAllTokenTypes() {
        RegisteredClient client = clientRepository.findByClientId(DEFAULT_CLIENT_ID);
        OAuth2Authorization authorization = fullAuthorization(client, "user1");
        authorizationService.save(authorization);

        OAuth2Authorization loaded = authorizationService.findById(authorization.getId());

        assertThat(loaded).isNotNull();
        assertThat(loaded.getPrincipalName()).isEqualTo("user1");
        assertThat(loaded.getAuthorizationGrantType()).isEqualTo(AuthorizationGrantType.AUTHORIZATION_CODE);
        assertThat(loaded.getAuthorizedScopes()).containsExactlyInAnyOrder("openid", "profile");
        assertThat(loaded.<String>getAttribute(OAuth2ParameterNames.STATE)).isEqualTo(token(authorization, "state"));
        assertThat(loaded.getToken(OAuth2AuthorizationCode.class).getToken().getTokenValue())
                .isEqualTo(authorization.getToken(OAuth2AuthorizationCode.class).getToken().getTokenValue());
        OAuth2AccessToken accessToken = loaded.getAccessToken().getToken();
        assertThat(accessToken.getTokenType()).isEqualTo(OAuth2AccessToken.TokenType.BEARER);
        assertThat(accessToken.getScopes()).containsExactlyInAnyOrder("openid", "profile");
        assertThat(loaded.getRefreshToken()).isNotNull();
        OidcIdToken idToken = loaded.getToken(OidcIdToken.class).getToken();
        assertThat(idToken.getSubject()).isEqualTo("user1");
    }

    @Test
    void findByTokenResolvesEachTokenType() {
        RegisteredClient client = clientRepository.findByClientId(DEFAULT_CLIENT_ID);
        OAuth2Authorization authorization = fullAuthorization(client, "user1");
        authorizationService.save(authorization);
        String id = authorization.getId();

        assertThat(authorizationService.findByToken(token(authorization, "state"), new OAuth2TokenType(OAuth2ParameterNames.STATE)).getId()).isEqualTo(id);
        assertThat(authorizationService.findByToken(token(authorization, "code"), new OAuth2TokenType(OAuth2ParameterNames.CODE)).getId()).isEqualTo(id);
        assertThat(authorizationService.findByToken(token(authorization, "access"), OAuth2TokenType.ACCESS_TOKEN).getId()).isEqualTo(id);
        assertThat(authorizationService.findByToken(token(authorization, "refresh"), OAuth2TokenType.REFRESH_TOKEN).getId()).isEqualTo(id);
        assertThat(authorizationService.findByToken(token(authorization, "id"), new OAuth2TokenType("id_token")).getId()).isEqualTo(id);
        assertThat(authorizationService.findByToken("nope", new OAuth2TokenType(OAuth2ParameterNames.USER_CODE))).isNull();
        assertThat(authorizationService.findByToken("nope", new OAuth2TokenType(OAuth2ParameterNames.DEVICE_CODE))).isNull();
        assertThat(authorizationService.findByToken("nope", new OAuth2TokenType("unsupported"))).isNull();
    }

    @Test
    void findByTokenWithoutTypeSearchesEveryTokenColumn() {
        RegisteredClient client = clientRepository.findByClientId(DEFAULT_CLIENT_ID);
        OAuth2Authorization authorization = fullAuthorization(client, "user1");
        authorizationService.save(authorization);

        for (String kind : new String[]{"state", "code", "access", "refresh", "id"}) {
            OAuth2Authorization found = authorizationService.findByToken(token(authorization, kind), null);
            assertThat(found).as("lookup by %s", kind).isNotNull();
            assertThat(found.getId()).isEqualTo(authorization.getId());
        }
        assertThat(authorizationService.findByToken("nope", null)).isNull();
    }

    @Test
    void saveUpdatesExistingAuthorizationAndRemoveDeletesIt() {
        RegisteredClient client = clientRepository.findByClientId(DEFAULT_CLIENT_ID);
        OAuth2Authorization authorization = OAuth2Authorization.withRegisteredClient(client)
                .id(UUID.randomUUID().toString())
                .principalName("user1")
                .authorizationGrantType(AuthorizationGrantType.CLIENT_CREDENTIALS)
                .build();
        authorizationService.save(authorization);
        assertThat(authorizationService.findById(authorization.getId()).getAccessToken()).isNull();

        Instant now = Instant.now().truncatedTo(ChronoUnit.MILLIS);
        OAuth2Authorization updated = OAuth2Authorization.from(authorization)
                .token(new OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER, "upd-" + authorization.getId(), now, now.plusSeconds(60)))
                .build();
        authorizationService.save(updated);
        assertThat(authorizationService.findById(authorization.getId()).getAccessToken().getToken().getTokenValue())
                .isEqualTo("upd-" + authorization.getId());

        authorizationService.remove(updated);
        assertThat(authorizationService.findById(authorization.getId())).isNull();
    }

    @Test
    void customGrantTypesSurviveRoundTrip() {
        RegisteredClient client = clientRepository.findByClientId(DEFAULT_CLIENT_ID);
        for (AuthorizationGrantType type : new AuthorizationGrantType[]{
                AuthorizationGrantType.REFRESH_TOKEN, AuthorizationGrantType.CLIENT_CREDENTIALS,
                new AuthorizationGrantType("urn:custom:grant")}) {
            OAuth2Authorization authorization = OAuth2Authorization.withRegisteredClient(client)
                    .id(UUID.randomUUID().toString()).principalName("user1").authorizationGrantType(type).build();
            authorizationService.save(authorization);
            assertThat(authorizationService.findById(authorization.getId()).getAuthorizationGrantType()).isEqualTo(type);
        }
    }

    @Test
    void authorizationForUnknownClientFailsToLoad() {
        String id = UUID.randomUUID().toString();
        jdbcTemplate.update("insert into oauth2_authorization(id, registered_client_id, principal_name, authorization_grant_type, attributes) "
                + "values (?, 'ghost-client', 'user1', 'client_credentials', '{}')", id);

        assertThatThrownBy(() -> authorizationService.findById(id))
                .isInstanceOf(DataRetrievalFailureException.class)
                .hasMessageContaining("ghost-client");
    }

    // --- consents -----------------------------------------------------------------------

    @Test
    void consentRoundTripAndRemove() {
        OAuth2AuthorizationConsent consent = OAuth2AuthorizationConsent.withId(DEFAULT_CLIENT_ID, "consent-user")
                .scope("openid").scope("profile")
                .build();
        consentService.save(consent);

        OAuth2AuthorizationConsent loaded = consentService.findById(DEFAULT_CLIENT_ID, "consent-user");
        assertThat(loaded).isNotNull();
        assertThat(loaded.getScopes()).containsExactlyInAnyOrder("openid", "profile");

        // saving again for the same client/principal replaces the granted scopes
        consentService.save(OAuth2AuthorizationConsent.from(loaded).authorities(a -> a.removeIf(g -> g.getAuthority().equals("SCOPE_profile"))).build());
        assertThat(consentService.findById(DEFAULT_CLIENT_ID, "consent-user").getScopes()).containsExactly("openid");

        consentService.remove(consent);
        assertThat(consentService.findById(DEFAULT_CLIENT_ID, "consent-user")).isNull();
    }

    @Test
    void consentForUnknownClientFailsToLoad() {
        jdbcTemplate.update("insert into oauth2_authorization_consent(registered_client_id, principal_name, authorities) "
                + "values ('ghost-client', 'user1', 'SCOPE_openid')");

        assertThatThrownBy(() -> consentService.findById("ghost-client", "user1"))
                .isInstanceOf(DataRetrievalFailureException.class);
    }

    // --- users (auth-common-jdbc) -------------------------------------------------------

    @Test
    void userDetailsAreLoadedWithAuthorities() {
        UserDetails user = userDetailsService.loadUserByUsername("user1");

        assertThat(user.isEnabled()).isTrue();
        assertThat(user.getAuthorities()).extracting("authority").containsExactly("USER");
        assertThatThrownBy(() -> userDetailsService.loadUserByUsername("nobody"))
                .isInstanceOf(UsernameNotFoundException.class);
    }

    @Test
    void ssoProviderAuthenticatesKnownUserAndRejectsDisabledOne() {
        Authentication result = ssoAuthProvider.authenticate(new UsernamePasswordAuthenticationToken("user1", "user1"));

        assertThat(result.isAuthenticated()).isTrue();
        assertThat(result.getName()).isEqualTo("user1");
        assertThat(result.getAuthorities()).extracting("authority").contains("USER", "FACTOR_CAS");
        assertThat(ssoAuthProvider.supports(UsernamePasswordAuthenticationToken.class)).isTrue();
        assertThatThrownBy(() -> ssoAuthProvider.authenticate(new UsernamePasswordAuthenticationToken("disabled", "disabled")))
                .isInstanceOf(DisabledException.class);
    }

    // --- helpers ------------------------------------------------------------------------

    private static RegisteredClient newClient() {
        String id = UUID.randomUUID().toString();
        return RegisteredClient.withId(id)
                .clientId("client-" + id)
                .clientName("test-client")
                .clientSecret("{noop}secret")
                .clientIdIssuedAt(Instant.now().truncatedTo(ChronoUnit.MILLIS))
                .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_POST)
                .clientAuthenticationMethod(ClientAuthenticationMethod.NONE)
                .clientAuthenticationMethod(new ClientAuthenticationMethod("custom_method"))
                .authorizationGrantType(AuthorizationGrantType.CLIENT_CREDENTIALS)
                .authorizationGrantType(new AuthorizationGrantType("urn:custom:grant"))
                .redirectUri("https://client.example/cb")
                .postLogoutRedirectUri("https://client.example/bye")
                .scope("read")
                .clientSettings(ClientSettings.builder().requireAuthorizationConsent(true).build())
                .build();
    }

    private static OAuth2Authorization fullAuthorization(RegisteredClient client, String principal) {
        String id = UUID.randomUUID().toString();
        Instant now = Instant.now().truncatedTo(ChronoUnit.MILLIS);
        Instant later = now.plusSeconds(300);
        // real ID tokens carry an unmodifiable LinkedHashMap (allow-listed by Spring Security's Jackson modules)
        Map<String, Object> claims = Collections.unmodifiableMap(new LinkedHashMap<>(Map.of("sub", principal)));
        return OAuth2Authorization.withRegisteredClient(client)
                .id(id)
                .principalName(principal)
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .authorizedScopes(java.util.Set.of("openid", "profile"))
                .attribute(OAuth2ParameterNames.STATE, "state-" + id)
                .token(new OAuth2AuthorizationCode("code-" + id, now, later))
                .token(new OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER, "access-" + id, now, later,
                        java.util.Set.of("openid", "profile")))
                .refreshToken(new OAuth2RefreshToken("refresh-" + id, now, later))
                // as Spring Authorization Server does, the ID token's claims travel in its metadata
                .token(new OidcIdToken("id-" + id, now, later, claims),
                        metadata -> metadata.put(OAuth2Authorization.Token.CLAIMS_METADATA_NAME, claims))
                .build();
    }

    private static String token(OAuth2Authorization authorization, String kind) {
        return kind + "-" + authorization.getId();
    }

    @Test
    void defaultClientInitIsIdempotentOnRestart() {
        String secretBefore = clientRepository.findByClientId(DEFAULT_CLIENT_ID).getClientSecret();

        ((com.github.brane08.oauth2.server.repository.jdbc.JdbcRegisteredClientRepository) clientRepository)
                .checkAndSaveDefaultClient();

        assertThat(clientRepository.findByClientId(DEFAULT_CLIENT_ID).getClientSecret())
                .as("existing client (and its secret) is kept").isEqualTo(secretBefore);
    }

    @Test
    void storedDefaultClientMissingNewUrisIsUpdatedAndKeepsItsSecret() {
        var repo = (com.github.brane08.oauth2.server.repository.jdbc.JdbcRegisteredClientRepository) clientRepository;
        var current = clientRepository.findByClientId(DEFAULT_CLIENT_ID);
        // as an older version stored it: one redirect URI, the old post-logout URI
        clientRepository.save(org.springframework.security.oauth2.server.authorization.client.RegisteredClient.from(current)
                .redirectUris(uris -> uris.retainAll(java.util.Set.of("https://sso.example.local:8040/login/oauth2/code/client-oidc")))
                .postLogoutRedirectUris(uris -> uris.retainAll(java.util.Set.of("https://sso.example.local:8040/logout")))
                .build());

        repo.checkAndSaveDefaultClient();

        var updated = clientRepository.findByClientId(DEFAULT_CLIENT_ID);
        assertThat(updated.getRedirectUris()).contains("https://sso-flux.example.local:8041/login/oauth2/code/client-oidc");
        assertThat(updated.getPostLogoutRedirectUris())
                .contains("https://sso.example.local:8040/home", "https://sso-flux.example.local:8041/home");
        assertThat(updated.getClientSecret()).isEqualTo(current.getClientSecret());
    }
}
