package com.github.brane08.oauth2.server.service;

import com.github.brane08.oauth2.server.domain.CustomAuthorizationConsent;
import com.github.brane08.oauth2.server.repository.CustomAuthorizationConsentRepository;
import org.springframework.dao.DataRetrievalFailureException;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationConsent;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationConsentService;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.stereotype.Component;
import org.springframework.util.Assert;
import org.springframework.util.StringUtils;

import java.util.HashSet;
import java.util.Set;

@Component
public class JdbcOAuth2AuthorizationConsentService implements OAuth2AuthorizationConsentService {
    private final CustomAuthorizationConsentRepository authorizationConsentRepository;
    private final RegisteredClientRepository registeredClientRepository;
    private final JdbcClient jdbcClient;

    public JdbcOAuth2AuthorizationConsentService(CustomAuthorizationConsentRepository authorizationConsentRepository,
                                                 RegisteredClientRepository registeredClientRepository,
                                                 JdbcClient jdbcClient) {
        this.jdbcClient = jdbcClient;
        Assert.notNull(authorizationConsentRepository, "authorizationConsentRepository cannot be null");
        Assert.notNull(registeredClientRepository, "registeredClientRepository cannot be null");
        this.authorizationConsentRepository = authorizationConsentRepository;
        this.registeredClientRepository = registeredClientRepository;
    }

    @Override
    public void save(OAuth2AuthorizationConsent authorizationConsent) {
        Assert.notNull(authorizationConsent, "authorizationConsent cannot be null");
        // The consent table has a composite key (registered_client_id, principal_name), which
        // JdbcAggregateTemplate cannot insert; upsert with plain SQL instead.
        CustomAuthorizationConsent entity = toEntity(authorizationConsent);
        int updated = this.jdbcClient.sql("update oauth2_authorization_consent set authorities = :authorities"
                        + " where registered_client_id = :registeredClientId and principal_name = :principalName")
                .paramSource(entity)
                .update();
        if (updated == 0) {
            this.jdbcClient.sql("insert into oauth2_authorization_consent(registered_client_id, principal_name, authorities)"
                            + " values (:registeredClientId, :principalName, :authorities)")
                    .paramSource(entity)
                    .update();
        }
    }

    @Override
    public void remove(OAuth2AuthorizationConsent authorizationConsent) {
        Assert.notNull(authorizationConsent, "authorizationConsent cannot be null");
        this.jdbcClient.sql("delete from oauth2_authorization_consent"
                        + " where registered_client_id = :registeredClientId and principal_name = :principalName")
                .param("registeredClientId", authorizationConsent.getRegisteredClientId())
                .param("principalName", authorizationConsent.getPrincipalName())
                .update();
    }

    @Override
    public OAuth2AuthorizationConsent findById(String registeredClientId, String principalName) {
        Assert.hasText(registeredClientId, "registeredClientId cannot be empty");
        Assert.hasText(principalName, "principalName cannot be empty");
        return this.authorizationConsentRepository.findByRegisteredClientIdAndPrincipalName(
                registeredClientId, principalName).map(this::toObject).orElse(null);
    }

    private OAuth2AuthorizationConsent toObject(CustomAuthorizationConsent authorizationConsent) {
        String registeredClientId = authorizationConsent.getRegisteredClientId();
        RegisteredClient registeredClient = this.registeredClientRepository.findById(registeredClientId);
        if (registeredClient == null) {
            throw new DataRetrievalFailureException(
                    "The RegisteredClient with id '" + registeredClientId + "' was not found in the RegisteredClientRepository.");
        }

        OAuth2AuthorizationConsent.Builder builder = OAuth2AuthorizationConsent.withId(
                registeredClientId, authorizationConsent.getPrincipalName());
        if (authorizationConsent.getAuthorities() != null) {
            for (String authority : StringUtils.commaDelimitedListToSet(authorizationConsent.getAuthorities())) {
                builder.authority(new SimpleGrantedAuthority(authority));
            }
        }

        return builder.build();
    }

    private CustomAuthorizationConsent toEntity(OAuth2AuthorizationConsent authorizationConsent) {
        CustomAuthorizationConsent entity = new CustomAuthorizationConsent();
        entity.setRegisteredClientId(authorizationConsent.getRegisteredClientId());
        entity.setPrincipalName(authorizationConsent.getPrincipalName());

        Set<String> authorities = new HashSet<>();
        for (GrantedAuthority authority : authorizationConsent.getAuthorities()) {
            authorities.add(authority.getAuthority());
        }
        entity.setAuthorities(StringUtils.collectionToCommaDelimitedString(authorities));

        return entity;
    }
}
