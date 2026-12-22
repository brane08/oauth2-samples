package com.github.brane08.oauth2.sso.client;

import com.nimbusds.jose.util.Resource;
import com.nimbusds.jose.util.ResourceRetriever;
import org.springframework.http.MediaType;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;

import java.io.IOException;
import java.net.URISyntaxException;
import java.net.URL;

/**
 * Nimbus {@link ResourceRetriever} backed by {@link RestClient}, so JWK Set fetches reuse the
 * gateway's pooled, trust-store-aware HTTP client (replaces the deprecated
 * {@code NimbusJwtDecoder...restOperations(RestTemplate)} wiring).
 */
public class RestClientResourceRetriever implements ResourceRetriever {

    private final RestClient restClient;

    public RestClientResourceRetriever(RestClient restClient) {
        this.restClient = restClient;
    }

    @Override
    public Resource retrieveResource(URL url) throws IOException {
        try {
            var response = restClient.get()
                    .uri(url.toURI())
                    .accept(MediaType.APPLICATION_JSON, MediaType.valueOf("application/jwk-set+json"))
                    .retrieve()
                    .toEntity(String.class);
            MediaType contentType = response.getHeaders().getContentType();
            return new Resource(response.getBody(), contentType != null ? contentType.toString() : null);
        } catch (RestClientException | URISyntaxException ex) {
            throw new IOException("Failed to retrieve " + url + ": " + ex.getMessage(), ex);
        }
    }
}
