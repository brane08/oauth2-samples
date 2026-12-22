package com.github.brane08.oauth2.sso.client;

import com.nimbusds.jose.util.Resource;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.test.web.client.MockRestServiceServer;
import org.springframework.web.client.RestClient;

import java.io.IOException;
import java.net.URI;
import java.net.URL;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.requestTo;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withStatus;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withSuccess;

class RestClientResourceRetrieverTests {

    private static final String JWKS = "https://auth.example.local:8077/oauth2/jwks";

    private final RestClient.Builder builder = RestClient.builder();
    private final MockRestServiceServer server = MockRestServiceServer.bindTo(builder).build();
    private final RestClientResourceRetriever retriever = new RestClientResourceRetriever(builder.build());

    private static URL url(String s) throws Exception {
        return URI.create(s).toURL();
    }

    @Test
    void returnsBodyAndContentType() throws Exception {
        server.expect(requestTo(JWKS)).andRespond(withSuccess("{\"keys\":[]}", MediaType.APPLICATION_JSON));

        Resource resource = retriever.retrieveResource(url(JWKS));

        assertThat(resource.getContent()).isEqualTo("{\"keys\":[]}");
        assertThat(resource.getContentType()).isEqualTo("application/json");
        server.verify();
    }

    @Test
    void missingContentTypeIsNull() throws Exception {
        server.expect(requestTo(JWKS)).andRespond(withSuccess().body("{}"));

        assertThat(retriever.retrieveResource(url(JWKS)).getContentType()).isNull();
    }

    @Test
    void httpErrorsBecomeIOException() throws Exception {
        server.expect(requestTo(JWKS)).andRespond(withStatus(HttpStatus.SERVICE_UNAVAILABLE));

        assertThatThrownBy(() -> retriever.retrieveResource(url(JWKS)))
                .isInstanceOf(IOException.class).hasMessageContaining(JWKS);
    }

    @Test
    @SuppressWarnings("deprecation") // the only way to build a URL that is not a valid URI
    void invalidUriBecomesIOException() {
        assertThatThrownBy(() -> retriever.retrieveResource(new URL("https://auth.example.local/a b")))
                .isInstanceOf(IOException.class);
    }
}
