package com.github.brane08.oauth2.e2e;

import org.junit.jupiter.api.extension.BeforeAllCallback;
import org.junit.jupiter.api.extension.ExtensionContext;

import java.io.IOException;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.zip.ZipFile;

/**
 * Starts the docker compose stack once per test run and stops it (with its volumes) at the end.
 *
 * <ul>
 *   <li>{@code -De2e.external=true}: the stack is already running; only wait for it</li>
 *   <li>{@code -De2e.keep=true}: leave the stack running afterwards (to poke at it)</li>
 *   <li>{@code -De2e.build=false}: reuse the images of an earlier run instead of rebuilding</li>
 * </ul>
 * Images are the {@code prebuilt} Dockerfile target, i.e. the jars this Maven build packaged.
 */
public final class ComposeStack implements BeforeAllCallback {

    static final Path ROOT = Path.of(System.getProperty("e2e.root", "..")).toAbsolutePath().normalize();
    private static final boolean EXTERNAL = Boolean.getBoolean("e2e.external");
    /** Own project for a managed stack; an external one is normally `docker compose up` from the root. */
    static final String PROJECT = System.getProperty("e2e.project", "").isBlank()
            ? (EXTERNAL ? "oauth2-samples" : "oauth2-samples-e2e")
            : System.getProperty("e2e.project");
    private static final boolean KEEP = Boolean.getBoolean("e2e.keep");
    /** false: reuse the images of an earlier run (offline, or Docker Hub rate-limiting builds). */
    private static final boolean BUILD = Boolean.parseBoolean(System.getProperty("e2e.build", "true"));
    private static final Duration STARTUP = Duration.ofMinutes(6);

    /**
     * docker-compose.yml has no default secrets. A managed (throw-away) stack gets these; an
     * external one uses the root .env, as `docker compose up` did.
     */
    static final Map<String, String> SECRETS = EXTERNAL ? dotEnv() : Map.of(
            "POSTGRES_PASSWORD", "e2e-postgres-password",
            "MONGO_PASSWORD", "e2e-mongo-password",
            "DEFAULT_CLIENT_SECRET", "e2e-client-secret");

    private static final List<String> MODULES =
            List.of("oauth2-server", "sso-gateway-mvc", "sso-gateway", "sso-client1", "sso-client2", "sso-client3");

    @Override
    public void beforeAll(ExtensionContext context) {
        Started started = context.getRoot().getStore(ExtensionContext.Namespace.GLOBAL)
                .computeIfAbsent(ComposeStack.class, key -> Started.attempt(), Started.class);
        if (started.failure() != null) {
            // started once per run: later test classes fail fast with the same cause
            throw started.failure();
        }
    }

    /** Outcome of the single start attempt; closing it stops the stack. */
    record Started(AutoCloseable stopper, RuntimeException failure) implements AutoCloseable {
        static Started attempt() {
            try {
                return new Started(start(), null);
            } catch (RuntimeException ex) {
                return new Started(null, ex);
            }
        }

        @Override
        public void close() throws Exception {
            if (stopper != null) {
                stopper.close();
            }
        }
    }

    private static AutoCloseable start() {
        try {
            if (!EXTERNAL) {
                ensureCerts();
                ensureJars();
                // default gateway profile even if the shell exports GATEWAY_PROFILE
                retrying(() -> compose(Duration.ofMinutes(10), Map.of("GATEWAY_PROFILE", ""), "up", "-d",
                        BUILD ? "--build" : "--no-build", "--wait", "--wait-timeout", String.valueOf(STARTUP.toSeconds())));
            } else if (!Files.exists(ROOT.resolve("certs/ca.pem"))) {
                throw new IllegalStateException("e2e.external=true but certs/ca.pem is missing");
            }
            awaitReady();
        } catch (Exception | AssertionError ex) {
            if (!EXTERNAL) {
                dumpLogs();
                stop();
            }
            throw ex instanceof RuntimeException re ? re : new IllegalStateException(ex.getMessage(), ex);
        }
        return () -> {
            if (!EXTERNAL && !KEEP) {
                stop();
            } else if (EXTERNAL && initialProfile != null && !initialProfile.equals(currentProfile)) {
                switchGatewayProfile(initialProfile);
            }
        };
    }

    private static void ensureCerts() throws IOException, InterruptedException {
        if (!Files.exists(ROOT.resolve("certs/ca.pem")) || !Files.exists(ROOT.resolve("certs/services.p12"))
                || !serviceCertCovers("sso-flux.example.local")) {
            run(ROOT.resolve("certs"), Duration.ofMinutes(1), Map.of(), "bash", "generate-certs.sh");
        } else if (!Files.exists(ROOT.resolve("certs/sso-assertion.key"))) {
            run(ROOT.resolve("certs"), Duration.ofMinutes(1), Map.of(), "bash", "generate-assertion-key.sh");
        }
    }

    /** Certificates from before a host was added lack its SAN: regenerate them then. */
    private static boolean serviceCertCovers(String host) throws IOException {
        Path crt = ROOT.resolve("certs/services.crt");
        if (!Files.exists(crt)) {
            return false;
        }
        try (var in = Files.newInputStream(crt)) {
            var cert = (java.security.cert.X509Certificate) java.security.cert.CertificateFactory.getInstance("X.509")
                    .generateCertificate(in);
            var names = cert.getSubjectAlternativeNames();
            return names != null && names.stream().anyMatch(name -> host.equals(name.get(1)));
        } catch (java.security.cert.CertificateException ex) {
            return false;
        }
    }

    private static void ensureJars() throws IOException {
        for (String module : MODULES) {
            Path jar = ROOT.resolve(module + "/target/" + module + "-0.1.jar");
            if (!Files.exists(jar)) {
                throw new IllegalStateException(jar + " is missing: run `mvn -Pe2e,production verify` from the root");
            }
        }
        try (ZipFile vaadin = new ZipFile(ROOT.resolve("sso-client3/target/sso-client3-0.1.jar").toFile())) {
            if (vaadin.stream().noneMatch(e -> e.getName().contains("META-INF/VAADIN/webapp/"))) {
                throw new IllegalStateException("sso-client3 jar has no Vaadin production bundle: "
                        + "build with -Pproduction (mvn -Pe2e,production verify)");
            }
        }
    }

    /** Readiness is per container; wait until httpd proxies to both gateways and the auth server answers. */
    static void awaitReady() throws InterruptedException {
        Instant deadline = Instant.now().plus(STARTUP);
        Browser probe = new Browser();
        String last = "";
        while (Instant.now().isBefore(deadline)) {
            try {
                HttpResponse<String> discovery = probe.get(Urls.AUTH + "/.well-known/openid-configuration");
                HttpResponse<String> edge = probe.get(Urls.SSO + "/home");
                HttpResponse<String> fluxEdge = probe.get(Urls.SSO_FLUX + "/home");
                if (discovery.statusCode() == 200 && edge.statusCode() < 500 && fluxEdge.statusCode() < 500) {
                    return;
                }
                last = "discovery=" + discovery.statusCode() + " edge=" + edge.statusCode() + " flux=" + fluxEdge.statusCode();
            } catch (IOException ex) {
                last = ex.toString();
            }
            TimeUnit.SECONDS.sleep(2);
        }
        throw new IllegalStateException("stack did not become ready: " + last);
    }

    /** Profile the gateway ran with before the first switch, and the one it runs with now. */
    private static String initialProfile;
    private static String currentProfile;

    /**
     * Makes sso-gateway-mvc run with the given Spring profile ("" = default), recreating it only
     * when it runs with another one. The original profile is restored when the run ends (an
     * external stack) or the stack is removed anyway (a managed one).
     */
    static synchronized void useGatewayProfile(String profile) {
        try {
            if (currentProfile == null) {
                currentProfile = runningGatewayProfile();
                initialProfile = currentProfile;
            }
            if (!profile.equals(currentProfile)) {
                switchGatewayProfile(profile);
            }
        } catch (IOException ex) {
            throw new IllegalStateException("cannot read the gateway's profile", ex);
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException(ex);
        }
    }

    /**
     * Recreates sso-gateway-mvc with the profile and waits until the edge answers again. httpd is
     * restarted too: it resolves the gateway's address at startup.
     */
    private static void switchGatewayProfile(String profile) {
        try {
            Map<String, String> env = Map.of("GATEWAY_PROFILE", profile);
            retrying(() -> compose(Duration.ofMinutes(5), env, "up", "-d", "--no-deps", "--no-build", "--wait",
                    "--wait-timeout", String.valueOf(STARTUP.toSeconds()), "sso-gateway-mvc"));
            compose(Duration.ofMinutes(2), env, "restart", "httpd-sso-sim");
            awaitReady();
            currentProfile = profile;
        } catch (Exception ex) {
            throw new IllegalStateException("could not switch sso-gateway-mvc to profile '" + profile + "'", ex);
        }
    }

    /** SPRING_PROFILES_ACTIVE of the running gateway container. */
    private static String runningGatewayProfile() throws IOException, InterruptedException {
        String container = output("docker", "compose", "-p", PROJECT, "ps", "-q", "sso-gateway-mvc").strip();
        if (container.isEmpty()) {
            throw new IllegalStateException("sso-gateway-mvc is not running in compose project " + PROJECT);
        }
        return output("docker", "inspect", container, "--format", "{{range .Config.Env}}{{println .}}{{end}}")
                .lines()
                .filter(line -> line.startsWith("SPRING_PROFILES_ACTIVE="))
                .map(line -> line.substring("SPRING_PROFILES_ACTIVE=".length()))
                .findFirst().orElse("");
    }

    /** KEY=VALUE lines of the root .env (empty if there is none). */
    private static Map<String, String> dotEnv() {
        Path file = ROOT.resolve(".env");
        if (!Files.exists(file)) {
            return Map.of();
        }
        try {
            Map<String, String> values = new java.util.HashMap<>();
            for (String line : Files.readAllLines(file)) {
                String trimmed = line.strip();
                int eq = trimmed.indexOf('=');
                if (!trimmed.startsWith("#") && eq > 0) {
                    values.put(trimmed.substring(0, eq).strip(), trimmed.substring(eq + 1).strip());
                }
            }
            return Map.copyOf(values);
        } catch (IOException ex) {
            throw new IllegalStateException("cannot read " + file, ex);
        }
    }

    private static String output(String... command) throws IOException, InterruptedException {
        ProcessBuilder builder = new ProcessBuilder(command).directory(ROOT.toFile()).redirectErrorStream(true);
        builder.environment().putAll(SECRETS);
        Process process = builder.start();
        String out = new String(process.getInputStream().readAllBytes(), java.nio.charset.StandardCharsets.UTF_8);
        if (!process.waitFor(1, TimeUnit.MINUTES) || process.exitValue() != 0) {
            throw new IllegalStateException(String.join(" ", command) + " failed: " + out);
        }
        return out;
    }

    private interface Step {
        void run() throws IOException, InterruptedException;
    }

    /** Registry hiccups (e.g. Docker Hub 429 on the base image manifest) are worth a few retries. */
    private static void retrying(Step step) throws IOException, InterruptedException {
        for (int attempt = 1; ; attempt++) {
            try {
                step.run();
                return;
            } catch (IllegalStateException ex) {
                if (attempt == 3) {
                    throw ex;
                }
                System.out.println("[e2e] attempt " + attempt + " failed (" + ex.getMessage() + "), retrying");
                TimeUnit.SECONDS.sleep(20L * attempt);
            }
        }
    }

    private static void stop() {
        try {
            compose(Duration.ofMinutes(3), Map.of(), "down", "-v", "--remove-orphans");
        } catch (Exception ex) {
            System.err.println("[e2e] docker compose down failed: " + ex.getMessage());
        }
    }

    private static void dumpLogs() {
        try {
            compose(Duration.ofMinutes(1), Map.of(), "ps", "-a");
            compose(Duration.ofMinutes(1), Map.of(), "logs", "--no-color", "--tail", "80");
        } catch (Exception ex) {
            System.err.println("[e2e] could not collect logs: " + ex.getMessage());
        }
    }

    private static void compose(Duration timeout, Map<String, String> env, String... args)
            throws IOException, InterruptedException {
        List<String> command = new ArrayList<>(List.of("docker", "compose", "-p", PROJECT));
        command.addAll(List.of(args));
        Map<String, String> environment = new java.util.HashMap<>(SECRETS);
        environment.putAll(env);
        environment.putIfAbsent("APP_IMAGE_TARGET", "prebuilt");
        run(ROOT, timeout, environment, command.toArray(String[]::new));
    }

    private static void run(Path dir, Duration timeout, Map<String, String> env, String... command)
            throws IOException, InterruptedException {
        System.out.println("[e2e] " + String.join(" ", command));
        ProcessBuilder builder = new ProcessBuilder(command).directory(dir.toFile()).redirectErrorStream(true);
        builder.environment().putAll(env);
        Process process = builder.start();
        // through System.out, not inheritIO(): the forked JVM's native stdout is surefire's channel
        Thread.ofVirtual().start(() -> {
            try (var output = process.inputReader()) {
                output.lines().forEach(line -> System.out.println("[e2e]   " + line));
            } catch (IOException ignored) {
                // process ended
            }
        });
        if (!process.waitFor(timeout.toSeconds(), TimeUnit.SECONDS)) {
            process.destroyForcibly();
            throw new IllegalStateException("timed out: " + String.join(" ", command));
        }
        if (process.exitValue() != 0) {
            throw new IllegalStateException("exit " + process.exitValue() + ": " + String.join(" ", command));
        }
    }

    private ComposeStack() {
    }
}
