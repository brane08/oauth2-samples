package com.github.brane08.oauth2.server.repository;

import com.github.brane08.oauth2.server.domain.CustomAuthorization;
import org.springframework.data.jdbc.repository.query.Query;
import org.springframework.data.repository.ListCrudRepository;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

import java.util.Optional;

@Repository
public interface CustomAuthorizationRepository extends ListCrudRepository<CustomAuthorization, String> {

    Optional<CustomAuthorization> findByState(String state);

    Optional<CustomAuthorization> findByAuthorizationCodeValue(String authorizationCode);

    Optional<CustomAuthorization> findByAccessTokenValue(String accessToken);

    Optional<CustomAuthorization> findByRefreshTokenValue(String refreshToken);

    Optional<CustomAuthorization> findByOidcIdTokenValue(String idToken);

    Optional<CustomAuthorization> findByUserCodeValue(String userCode);

    Optional<CustomAuthorization> findByDeviceCodeValue(String deviceCode);

    @Query("select * from oauth2_authorization where state = :token" +
            " or authorization_code_value = :token" +
            " or access_token_value = :token" +
            " or refresh_token_value = :token" +
            " or oidc_id_token_value = :token" +
            " or user_code_value = :token" +
            " or device_code_value = :token"
    )
    Optional<CustomAuthorization> findByStateOrAuthorizationCodeValueOrAccessTokenValueOrRefreshTokenValueOrOidcIdTokenValueOrUserCodeValueOrDeviceCodeValue(@Param("token") String token);
}
