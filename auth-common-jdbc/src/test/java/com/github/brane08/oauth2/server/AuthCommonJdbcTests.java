package com.github.brane08.oauth2.server;

import com.github.brane08.oauth2.server.domain.AppUser;
import com.github.brane08.oauth2.server.domain.Authority;
import com.github.brane08.oauth2.server.repository.AppUserRepository;
import com.github.brane08.oauth2.server.service.LocalUserDetailsService;
import com.github.brane08.oauth2.server.web.SsoAuthenticationProvider;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.security.authentication.DisabledException;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UsernameNotFoundException;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

@SpringBootTest
class AuthCommonJdbcTests {

    @Autowired
    AppUserRepository repository;

    @Test
    void userIsLoadedWithAuthorities() {
        AppUser user = repository.findAppUserByUsername("user1").orElseThrow();

        assertThat(user.getEmail()).isEqualTo("user1@domain.com");
        assertThat(user.isEnabled()).isTrue();
        assertThat(user.getLastUsed()).isNull();
        assertThat(user.getAuthorities()).extracting(Authority::getAuthority).containsExactlyInAnyOrder("USER", "ADMIN");
        assertThat(repository.findAppUserByUsername("nobody")).isEmpty();
    }

    @Test
    void userDetailsServiceMapsUsers() {
        LocalUserDetailsService service = new LocalUserDetailsService(repository);

        UserDetails details = service.loadUserByUsername("user1");
        assertThat(details.getUsername()).isEqualTo("user1");
        assertThat(details.getPassword()).isEqualTo("{noop}pw");
        assertThat(details.getAuthorities()).extracting("authority").containsExactlyInAnyOrder("USER", "ADMIN");
        assertThat(service.loadUserByUsername("locked").isEnabled()).isFalse();
        assertThatThrownBy(() -> service.loadUserByUsername("nobody")).isInstanceOf(UsernameNotFoundException.class);
    }

    @Test
    void ssoProviderTrustsTheSsoValueButChecksAccountStatus() {
        SsoAuthenticationProvider provider = new SsoAuthenticationProvider(new LocalUserDetailsService(repository));

        Authentication auth = provider.authenticate(new UsernamePasswordAuthenticationToken("user1", "user1"));
        assertThat(auth.isAuthenticated()).isTrue();
        assertThat(auth.getName()).isEqualTo("user1");
        assertThat(auth.getCredentials()).isNull();
        assertThat(auth.getAuthorities()).extracting("authority").contains("USER", "ADMIN", "FACTOR_CAS");

        assertThatThrownBy(() -> provider.authenticate(new UsernamePasswordAuthenticationToken("locked", "locked")))
                .isInstanceOf(DisabledException.class);
        assertThatThrownBy(() -> provider.authenticate(new UsernamePasswordAuthenticationToken("nobody", "nobody")))
                .isInstanceOf(UsernameNotFoundException.class);
        assertThat(provider.supports(UsernamePasswordAuthenticationToken.class)).isTrue();
        assertThat(provider.supports(TestingAuthenticationToken.class)).isFalse();
    }

    @Test
    void entityAccessorsAndEquality() {
        Instant now = Instant.now().truncatedTo(ChronoUnit.MILLIS);
        AppUser user = new AppUser("u", "p", true, now);
        user.setUsername("u2");
        user.setPassword("p2");
        user.setEmail("u2@x");
        user.setEnabled(false);
        user.setLastUsed(now.plusSeconds(1));
        Authority authority = new Authority("u2", "USER");
        authority.setUsername("u3");
        authority.setAuthority("ADMIN");
        user.setAuthorities(Set.of(authority));

        assertThat(user).extracting(AppUser::getUsername, AppUser::getPassword, AppUser::getEmail, AppUser::isEnabled, AppUser::getLastUsed)
                .containsExactly("u2", "p2", "u2@x", false, now.plusSeconds(1));
        assertThat(authority).extracting(Authority::getUsername, Authority::getAuthority).containsExactly("u3", "ADMIN");

        AppUser same = new AppUser("u2", "other", true, null);
        assertThat(user).isEqualTo(user).isEqualTo(same).hasSameHashCodeAs(same)
                .isNotEqualTo(new AppUser("x", "p", true, null)).isNotEqualTo(null).isNotEqualTo("u2");
        Authority sameAuthority = new Authority("u3", "ADMIN");
        assertThat(authority).isEqualTo(authority).isEqualTo(sameAuthority).hasSameHashCodeAs(sameAuthority)
                .isNotEqualTo(new Authority("u3", "USER")).isNotEqualTo(new Authority("x", "ADMIN"))
                .isNotEqualTo(null).isNotEqualTo("ADMIN");
        assertThat(AppUser.toUserDetails(user).isEnabled()).isFalse();
    }
}
