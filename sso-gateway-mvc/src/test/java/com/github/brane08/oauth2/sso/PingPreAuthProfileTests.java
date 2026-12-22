package com.github.brane08.oauth2.sso;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.WebApplicationContext;

import static org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers.springSecurity;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Gateway under the {@code ping-preauth} profile: the fronting SSO's header replaces OIDC login.
 */
@SpringBootTest
@ActiveProfiles({"test", "ping-preauth"})
@Import(TestInfra.class)
class PingPreAuthProfileTests {

    @Autowired
    WebApplicationContext context;

    @Test
    void pingHeaderAuthenticatesProtectedRequests() throws Exception {
        MockMvc mvc = MockMvcBuilders.webAppContextSetup(context).apply(springSecurity()).build();

        // authenticated, so security lets it through; no route/handler for this path -> 404, not a login redirect
        mvc.perform(get("/not-routed").header("Sm_user", "alice").accept(MediaType.TEXT_HTML))
                .andExpect(status().isNotFound());
    }

    @Test
    void withoutPingHeaderOidcLoginIsStillRequired() throws Exception {
        MockMvc mvc = MockMvcBuilders.webAppContextSetup(context).apply(springSecurity()).build();

        mvc.perform(get("/not-routed").accept(MediaType.TEXT_HTML))
                .andExpect(status().isFound())
                .andExpect(redirectedUrl("/oauth2/authorization/client-oidc"));
    }
}
