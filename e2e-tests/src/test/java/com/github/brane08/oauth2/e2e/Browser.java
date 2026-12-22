package com.github.brane08.oauth2.e2e;

import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;
import java.io.IOException;
import java.io.InputStream;
import java.net.CookieManager;
import java.net.CookiePolicy;
import java.net.HttpCookie;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.KeyStore;
import java.security.cert.CertificateFactory;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

/**
 * A minimal browser: one cookie jar, TLS trusting only the stack's local CA, and redirects
 * followed by hand so tests can assert every hop. Always connects directly (no proxy).
 */
final class Browser {

    static final String HTML = "text/html,application/xhtml+xml";

    private static final SSLContext SSL = localCaContext();
    private static final int MAX_REDIRECTS = 15;

    private final CookieManager cookies = new CookieManager(null, CookiePolicy.ACCEPT_ALL);
    private final HttpClient client = HttpClient.newBuilder()
            .sslContext(SSL)
            // the default ProxySelector honours https.proxyHost; the stack is local
            .proxy(HttpClient.Builder.NO_PROXY)
            .cookieHandler(cookies)
            .followRedirects(HttpClient.Redirect.NEVER)
            .connectTimeout(Duration.ofSeconds(10))
            .build();

    /** Every response of a redirect chain; the last one is the page the browser ends up on. */
    record Navigation(List<HttpResponse<String>> hops) {
        HttpResponse<String> last() {
            return hops.getLast();
        }

        List<String> urls() {
            return hops.stream().map(r -> r.uri().toString()).toList();
        }
    }

    /** A cookie as the fronting SSO / gateway would have set it, for the whole example.local domain. */
    void addDomainCookie(String name, String value) {
        HttpCookie cookie = new HttpCookie(name, value);
        cookie.setDomain(".example.local");
        cookie.setPath("/");
        cookie.setSecure(true);
        cookie.setVersion(0);
        cookies.getCookieStore().add(URI.create(Urls.AUTH), cookie);
    }

    /** Forgets a cookie on every host, as if it had expired. */
    void removeCookie(String name) {
        var store = cookies.getCookieStore();
        store.getCookies().stream().filter(c -> c.getName().equals(name)).toList()
                .forEach(c -> store.getURIs().forEach(uri -> store.remove(uri, c)));
        store.getCookies().stream().filter(c -> c.getName().equals(name)).toList().forEach(c -> store.remove(null, c));
    }

    boolean hasCookie(String name) {
        return cookies.getCookieStore().getCookies().stream().anyMatch(c -> c.getName().equals(name));
    }

    HttpResponse<String> get(String url, String... headers) throws IOException, InterruptedException {
        return send(request(url, headers).GET().build());
    }

    HttpResponse<String> postForm(String url, Map<String, String> form, String... headers)
            throws IOException, InterruptedException {
        String body = form.entrySet().stream()
                .map(e -> enc(e.getKey()) + "=" + enc(e.getValue()))
                .collect(Collectors.joining("&"));
        return send(request(url, headers)
                .header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString(body)).build());
    }

    /** GET as a browser navigation: Accept text/html, following redirects across hosts. */
    Navigation navigate(String url) throws IOException, InterruptedException {
        List<HttpResponse<String>> hops = new ArrayList<>();
        URI next = URI.create(url);
        for (int i = 0; i <= MAX_REDIRECTS; i++) {
            HttpResponse<String> response = get(next.toString(), "Accept", HTML);
            hops.add(response);
            String location = response.headers().firstValue("Location").orElse(null);
            if (response.statusCode() / 100 != 3 || location == null) {
                return new Navigation(hops);
            }
            next = next.resolve(location);
        }
        throw new IllegalStateException("more than " + MAX_REDIRECTS + " redirects: " + new Navigation(hops).urls());
    }

    private static HttpRequest.Builder request(String url, String... headers) {
        HttpRequest.Builder builder = HttpRequest.newBuilder(URI.create(url)).timeout(Duration.ofSeconds(30));
        if (headers.length > 0) {
            builder.headers(headers);
        }
        return builder;
    }

    private HttpResponse<String> send(HttpRequest request) throws IOException, InterruptedException {
        return client.send(request, HttpResponse.BodyHandlers.ofString());
    }

    private static String enc(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8);
    }

    private static SSLContext localCaContext() {
        try (InputStream pem = Files.newInputStream(ComposeStack.ROOT.resolve("certs/ca.pem"))) {
            KeyStore trust = KeyStore.getInstance(KeyStore.getDefaultType());
            trust.load(null, null);
            trust.setCertificateEntry("local-dev-root", CertificateFactory.getInstance("X.509").generateCertificate(pem));
            TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
            tmf.init(trust);
            SSLContext context = SSLContext.getInstance("TLS");
            context.init(null, tmf.getTrustManagers(), null);
            return context;
        } catch (Exception ex) {
            throw new IllegalStateException("cannot load " + ComposeStack.ROOT.resolve("certs/ca.pem")
                    + " (run certs/generate-certs.sh)", ex);
        }
    }
}
