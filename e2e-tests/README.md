# e2e-tests

Black-box tests over HTTPS against the real stack from `docker-compose.yml`: Postgres, Mongo,
the auth server, sso-gateway-mvc behind the httpd SSO simulator, and the three clients.
They are only part of the build with `-Pe2e`.

```bash
mvn -Pe2e,production verify        # unit tests + coverage gates + e2e
```

`production` makes sso-client3 a Vaadin production jar, which its image needs.

What happens:

1. `certs/generate-certs.sh` runs if `certs/ca.pem` is missing (needs `openssl` and `keytool`).
2. `docker compose -p oauth2-samples-e2e up -d --build --wait` with `APP_IMAGE_TARGET=prebuilt`:
   the images copy the jars this build just packaged (no Maven inside Docker).
3. The `*IT` tests run (failsafe). `*.example.local` resolves to 127.0.0.1 through
   `jdk.net.hosts.file`, so `/etc/hosts` is not touched. TLS trusts only `certs/ca.pem`.
4. `docker compose -p oauth2-samples-e2e down -v`: containers and volumes are removed.

The stack publishes fixed ports (5432, 8040, 8077, 8078, 8081-8083), so stop a dev stack first
or run the tests against it:

| Option | Effect |
|---|---|
| `-De2e.external=true` | use an already running stack (`docker compose up -d`, project `oauth2-samples`); don't start or stop it. the gateway is recreated with each test class's profile when needed, and the original profile is restored at the end |
| `-De2e.project=...` | compose project name (default `oauth2-samples-e2e`, or `oauth2-samples` with `e2e.external`) |
| `-De2e.keep=true` | leave the stack running after the tests |
| `-De2e.build=false` | reuse the images of an earlier run (`docker compose up --no-build`); they must match the current jars |
| `-De2e.client-secret=...` | if `DEFAULT_CLIENT_SECRET` is not the default `changeit` |
| `-De2e.sso-assertion-secret=...` | if the stack's `SSO_ASSERTION_SECRET` is set in `.env` (an exported `SSO_ASSERTION_SECRET` is picked up) |
| `-DskipITs` | build without starting the stack |

Re-running only the e2e tests after a full build:

```bash
mvn -Pe2e,production install -DskipTests     # once, so -pl can resolve the app modules
mvn -Pe2e verify -pl e2e-tests [-De2e.external=true]
```

Coverage:

- `AuthServerIT`: discovery and JWKS; 401 JSON for API callers vs. 302 to the gateway for
  browsers; `client_credentials` with introspection and a wrong secret; the authorization-code
  flow with PKCE from a signed `GATEWAY_SSO` assertion, the `roles` claim, `/userinfo`,
  introspection, refresh, code replay; an unknown user gets no code; a plain-username cookie,
  an assertion signed with another key, or an expired one is no login.
- `SsoLoginIT`: the browser login through httpd → gateway → auth server → back (public
  `redirect_uri` built from forwarded headers, PKCE, no SSO loop); the relayed token at
  client1 (`/mvc/api`), `/userinfo`, client2 and client3; htmx pagination keeping
  keyword/sort, following the rendered Next link, the search POST, htmx-only fragments; a
  session-less API call (401) and page (redirect to login).
- `PingPreAuthIT` (sso-gateway-mvc with `ping-preauth`; runs last): the edge's `Sm_user` is
  trusted with no OIDC redirect in the browser and becomes a `GATEWAY_SSO` assertion for user1; identity
  headers a client sends are overwritten by httpd; the gateway obtains the user's tokens over
  the back channel and every route works (client1 page, API and htmx search, `/userinfo`,
  client2, client3); another browser of the same user reuses the stored token.

Not covered: the reactive `sso-gateway` (not in compose).

`docker compose up --build` resolves the base images on Docker Hub, which rate-limits anonymous
clients (HTTP 429); the start is retried three times. If the limit persists and the app jars
have not changed since the last run, `-De2e.build=false` reuses the existing images.
