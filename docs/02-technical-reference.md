# Auth Server: Technical Reference

**Audience:** architects, backend developers, DevOps, security reviewers.
**Related pages:** [Functional flows](01-functional-flows.md) · [Admin API](03-admin-api.md) · [Onboarding guide](04-onboarding-guide.md) · [Developer guide](05-developer-guide.md)

This page describes the system as implemented in the code base. Where something is a design option and not built, it is listed in section 15.

---

## 1. Summary

| Item | Value |
|---|---|
| Purpose | Central OAuth 2.0 / OpenID Connect authorization server. Applications keep their own user directories. |
| Framework | Spring Boot 4.1.0, Spring Authorization Server (via `spring-boot-starter-oauth2-authorization-server`), Spring Security 7 |
| Java | 21 (the POM notes Java 25 can be used if the toolchain supports it) |
| Database | Oracle (tested target: Oracle 23ai Free for local work; needs 12c or later for identity columns). Flyway migrations V1 to V6. |
| Login page | Thymeleaf template `login.html` |
| Shared login sessions | Spring Session JDBC (tables `SPRING_SESSION*`) so several nodes work without sticky sessions |
| Metrics | Micrometer with the Prometheus registry |
| Access tokens | Opaque (reference) tokens, 30 minutes, checked by introspection |
| Refresh tokens | Rotating, with reuse detection, 1 hour idle and 10 hours absolute |
| Port | 9000 by default |
| Companion projects | `auth-gateway` (browser-facing BFF), `auth-introspection-client` (library for APIs), demo projects (dev only) |

## 2. Architecture

```mermaid
flowchart LR
    subgraph Browser side
      B[Browser / Angular UI]
    end
    subgraph Application
      GW[Gateway / BFF\nSession in Redis]
      BE[Application backend\nown login screen]
      API[Application API\ntoken filter]
      VS[Verify service\nown users]
    end
    subgraph Platform
      AS1[Auth Server node 1]
      AS2[Auth Server node 2]
      DB[(Oracle)]
    end
    B -- cookie --> GW
    B -- own screen --> BE
    GW -- Bearer token --> API
    GW -- code flow, refresh, revoke --> AS1
    BE -- app_login, refresh, revoke --> AS1
    API -- introspect --> AS1
    AS1 -- verify, status --> VS
    AS1 --- DB
    AS2 --- DB
```

Deployment rules:

- Run **two or more identical, stateless nodes** behind a load balancer. All state is in Oracle: clients, authorizations and tokens, sessions, login sessions, audit.
- **All nodes must use the same signing keystore.**
- Terminate TLS at the load balancer and pass `X-Forwarded-Proto` and `X-Forwarded-For`. The application honours them (`forward-headers-strategy: framework`). Strip `X-Forwarded-For` from outside requests.
- The load balancer health check is `GET /actuator/health`.
- Admin calls (`/admin/**`) and the hand-off endpoint should be reachable only from private networks. The code does not restrict them by address, so the network must.

## 3. Endpoints

### 3.1 Protocol endpoints (framework)

| Method and path | Caller | Authentication | Purpose |
|---|---|---|---|
| `GET /oauth2/authorize` | Browser | Login session | Start the authorization code flow. PKCE (`S256`) is required. Not signed in: redirect to `/login`. |
| `POST /oauth2/token` | Backend, gateway, service | Client secret (Basic or form body) | Token endpoint. Grants: `authorization_code`, `refresh_token`, `client_credentials`, plus the custom `app_login` and `handoff` (section 4). |
| `POST /oauth2/introspect` | API | The API's own client credentials | Is this token active, and what does it say. Audience checked (section 7). |
| `POST /oauth2/revoke` | Backend, gateway | Client secret | Revoke a refresh token, or an access token. A refresh token takes its access token with it. |
| `GET /oauth2/jwks` | Anyone | None | Public signing keys (used for ID tokens). |
| `GET /.well-known/openid-configuration` and `/.well-known/oauth-authorization-server` | Anyone | None | Discovery documents. |
| `GET` or `POST /connect/logout` | Browser | `id_token_hint` | OpenID Connect logout. Also revokes the tokens of that session (section 6). |

The framework exposes a few other standard endpoints. No registered client has a grant that uses them (there are no device-code or dynamic-registration grants), so they are not part of the service. `/userinfo` exists but is not usable with opaque access tokens, and the gateway does not call it.

### 3.2 Custom endpoints

| Method and path | Caller | Authentication | Purpose |
|---|---|---|---|
| `GET /login` | Browser | None | The central login page. Shows a form only when the sign-in started from a registered application. |
| `POST /login` | Browser | Form with CSRF token | Submits the credentials. |
| `POST /oauth2/handoff` | Source application backend, or a hand-off issuer (for example the eKYC API) | Client secret (Basic) plus, in the body, the user's access token (source) or the source client's service token (issuer) | Issue a one-time hand-off code. |
| `POST /admin/resource-servers`, `GET /admin/resource-servers`, `POST /admin/resource-servers/{id}/enable` and `/disable` | Platform admin | Bearer token, scope `auth.admin` | Register and manage APIs. |
| `POST /admin/apps`, `POST /admin/apps/{clientId}/rotate-secret`, `POST /admin/apps/{clientId}/directory/enable` and `/disable`, `GET` and `POST /admin/apps/{clientId}/handoff-links` | Platform admin | Bearer token, scope `auth.admin` | Register and manage applications. |
| `POST /admin/sessions/revoke` | Application backend | Bearer token, scope `auth.revoke` | Sign a user out of every session. |
| `GET /actuator/health` | Load balancer | None | Health. |
| `GET /actuator/prometheus` | Monitoring | Source address in `authserver.metrics.allowed-addresses` | Metrics. Everything else under `/actuator` is closed. |
| `/dev/demo-directory/*` | Dev only | Shared key | A stand-in verify service. Exists only with the `dev` profile. |

All admin calls are described in the [Admin API](03-admin-api.md).

## 4. Grants

| Grant type | Registered as | Who uses it | Outcome |
|---|---|---|---|
| `authorization_code` (+ PKCE) | standard | A gateway doing the browser login | Access token, refresh token, ID token (with scope `openid`) |
| `refresh_token` | standard | Gateway or backend | New access token and a new refresh token |
| `client_credentials` | standard | Services, partners, admin clients | Access token only |
| `app_login` | custom (`grant_type=app_login`) | An application backend with its own login screen | Access token and refresh token |
| `handoff` | custom (`grant_type=handoff`) | The gateway of the target application | Access token only, with `sub`, `src`, `roles` and `context` in the response |

### 4.1 `app_login` request

`POST /oauth2/token`, form-encoded **body**, client authenticated with Basic (or the secret in the body):

| Parameter | Required | Notes |
|---|---|---|
| `grant_type` | yes | `app_login` |
| `username` | yes | Up to 200 characters |
| `password` | yes | Up to 256 characters. Must be in the body, never in the URL. |
| `scope` | no | Space-separated. Must be registered for the client. `openid` and anything starting `auth.` are refused. At most 20 scopes. |

The converter is strict: a query string on the request, a repeated parameter or an unknown parameter is refused with `invalid_request`. The client must hold the `app_login` grant and must authenticate with a secret.

### 4.2 `handoff` request

`POST /oauth2/token` with `grant_type=handoff`, `code` (up to 200 characters, from `/oauth2/handoff`), optional `scope`, client authenticated as the **target** application. Same strictness as above.

### 4.3 Hand-off code endpoint

`POST /oauth2/handoff`, Basic client authentication, JSON body:

```json
{ "targetClientId": "app2", "subjectToken": "<the user's access token>", "context": "optional printable text" }
```

Response `200`: `{ "code": "<256-bit random, base64url>", "expires_in": 60 }` with `Cache-Control: no-store`.

**Hand-off on behalf of a client** (a client registered with `handoffIssuerFor`, for example the eKYC API's `ekyc-svc`) uses the same endpoint with this body; `subjectToken` is the **service token of the source client** (for example a partner that called the API with `client_credentials`):

```json
{ "targetClientId": "ekyc", "subjectToken": "<source client's service token>", "userRef": "agent-77",
  "roles": ["PARTNER_AGENT"], "context": "optional printable text" }
```

The Auth Server checks that the token is an active `client_credentials` token of another client, that the source lists the target and the target accepts the source, and that `roles` (default: all) are within the source's `handoffRoles`. The person becomes `<source clientId>:<userRef>`; the resulting token carries `asserted = true`. Extra errors: `429 too_many_requests` (limit `authserver.handoff.max-issues-per-minute`, default 60 per source). Full description: [eKYC authentication](08-ekyc-authentication-registration.md).
The check list and error codes are in section 10 and in the [Functional flows](01-functional-flows.md#11-flow-g-hand-off-between-applications).

## 5. Tokens

| Token | Format | Lifetime | Notes |
|---|---|---|---|
| Access token | Opaque reference token | 30 minutes (set per client at registration) | Stored in `oauth2_authorization`. Validated by introspection. |
| Refresh token | Opaque | Equal to the idle timeout, 1 hour, set per client at registration. Each use issues a new one. | `reuseRefreshTokens(false)`: rotation on every use |
| ID token | Signed JWT (RS256) | Framework default | Only for `authorization_code` with scope `openid` |
| Authorization code | Opaque | Framework default (short) | One use. PKCE required. |
| Hand-off code | 256-bit random value, stored as SHA-256 | 60 seconds (`authserver.handoff.code-ttl`) | One use. Context is wiped on use. |
| Login session (central page) | Spring Session cookie | 30 minutes idle | `HttpOnly`, `SameSite=Lax`, `Secure` by default |

Clients registered through the admin API get: both `client_secret_basic` and `client_secret_post`, PKCE required, no consent screen, reference tokens, 30-minute access tokens, refresh tokens that live for the idle timeout and are not reused.

### 5.1 Subject and claims

The token **subject** is `<clientId>:<userId>`. Client ids may not contain `:`.

Claims added to every access token by `AccessTokenClaimsCustomizer`:

| Claim | Meaning |
|---|---|
| `aud` | Audience(s) from `client_audience` for the client. Read through a 60-second cache. |
| `roles` | The user's roles from the directory. After a refresh, the roles read from the directory just then. Sign-in factor authorities are left out. |
| `dir` | The application whose directory the user belongs to (the part before `:`) |
| `uid` | The application's own user id (the part after `:`) |
| `src` | Only on hand-off tokens: the source application |
| `sub`, `iss`, `iat`, `exp`, `scope`, `client_id` | Standard |

Example introspection answer for an application user:

```json
{
  "active": true,
  "sub": "demo-ui:1001",
  "aud": ["demo-api"],
  "roles": ["USER"],
  "dir": "demo-ui",
  "uid": "1001",
  "scope": "app",
  "client_id": "demo-ui",
  "token_type": "Bearer",
  "iss": "http://localhost:9000",
  "iat": 1761000000,
  "exp": 1761001800
}
```

A `client_credentials` token has no `roles`, `dir` or `uid` claims; the API library treats it as a service.

Example `handoff` token response (extra fields next to the standard ones):

```json
{
  "access_token": "...", "token_type": "Bearer", "expires_in": 1799, "scope": "app2.ui",
  "sub": "app1:1001", "src": "app1", "roles": "USER ADMIN", "context": "ENC(proposal=P123;quote=Q9)"
}
```

## 6. Sessions and logout

A **session** is one authorization (one sign-in). It is tracked in `auth_session` (id = authorization id). The tracking wrapper `SessionTrackingAuthorizationService` keeps it up to date whenever an authorization with a refresh token is saved.

| Rule | Value | Where |
|---|---|---|
| Idle timeout | 1 h | Refresh token lifetime (`authserver.session.idle`, applied at registration) |
| Absolute timeout | 10 h | `authserver.session.absolute`, written to `auth_session.expires_at` at the first save |
| Reuse grace | 10 s | `authserver.session.reuse-grace` |
| Reuse detection | Hash of every replaced refresh token is kept in `refresh_token_history`. A replaced token presented after the grace period revokes the whole session (`REFRESH_REUSE`). | `DirectoryRefreshTokenAuthenticationProvider` |
| Directory re-check on refresh | `loadById` on the application's directory. Missing or disabled revokes the session. Unreachable gives `503 temporarily_unavailable` without consuming the token. | same |
| Revoke | All tokens of the authorization are invalidated (access, refresh, ID) and `auth_session.revoked_at` is set | `SessionRevocationService` |
| Logout (backend) | `POST /oauth2/revoke` with the refresh token | framework |
| Logout (browser) | `/connect/logout?id_token_hint=...` ends the login session and then revokes the session of that ID token | `RevokingOidcLogoutAuthenticationProvider` |
| Revoke all of one user | Revokes **every** authorization whose principal name is `<clientId>:<userId>`, across all clients, so hand-off tokens held by other applications are revoked too | `SessionRevocationService.revokeAllFor` |

Bookkeeping errors are logged but never fail a token request. In the worst case a missing rotation record means reuse is not detected for that one rotation.

## 7. Introspection and audience rule

`/oauth2/introspect` is wrapped by `AudienceCheckingIntrospectionProvider`:

1. The framework answers first (active or not, with claims).
2. If the token is active, the caller must be a **registered, enabled resource server** (row in `resource_server` whose `introspection_client_id` is the caller) **and** the token's `aud` must contain that resource server's audience.
3. Otherwise the answer is `{"active": false}`, the same as for an unknown token, and `INTROSPECT_DENIED` is audited.

Refresh tokens carry no audience, so they always read as inactive here. The resource server lookup is cached for 30 seconds.

## 8. User directories

Each application has at most one row in `client_directory_config`. The Auth Server finds it by the `client_id` of the sign-in.

| Type | How the Auth Server asks | Recommended |
|---|---|---|
| `REMOTE` | HTTP calls to the application's verify and status endpoints, with header `X-Auth-Server-Key` | Yes. The application's own rules stay in the application. |
| `JDBC` | Read-only queries on the application's database (`auth_query` by `:username`, `load_query` by `:userId`), password hash verified by the Auth Server (`BCRYPT` or `DELEGATING`) | Only if the application cannot expose a service |

REMOTE contract in short (full text in the [Onboarding guide](04-onboarding-guide.md#7-the-verify-service-contract)):

- `POST verify_url` with `{ "username", "password", "clientId", "ipAddress" }`. Answer **HTTP 200** with `status` in `SUCCESS`, `INVALID_CREDENTIALS`, `LOCKED`, `EXPIRED`, `MUST_CHANGE_PASSWORD`, `DISABLED`. For `SUCCESS` also `userId`, `displayName`, `roles`, `active`. Anything else is an error and the login fails closed.
- `POST status_url` with `{ "userId" }`. Answer 200 with the same shape, or **404** if the user no longer exists.
- Any non-200 answer, timeout or unreadable body is "directory unavailable". It is never treated as a wrong password.
- `verify_url` and `status_url` must be `https` (plain `http` only for `localhost`). Redirects are never followed. Timeouts: connect 3 s, read 5 s (`authserver.directory.*`).

The shared key is never stored in the database. `verify_secret_ref` (or `jdbc_secret_ref`) names it, and `SecretResolver` reads the property `authserver.secrets.<ref>`, which in production is an environment variable, for example `AUTHSERVER_SECRETS_ILOUNGE_VERIFY` for the reference `ilounge-verify`.

`DirectoryProviderRegistry` creates each provider once (with its connection pool for JDBC), re-reads the config row every `authserver.directory.config-refresh` (60 s), rebuilds the provider when the row changes and closes it when the row is disabled or deleted. A disabled directory means nobody of that application can sign in or refresh.

## 9. Data model

| Table | Purpose | Notes |
|---|---|---|
| `oauth2_registered_client` | Registered applications, APIs and machine clients | Framework table. Secret stored hashed (`{bcrypt}`). |
| `oauth2_authorization` | Every sign-in: tokens, codes, state, principal | Token value columns are `VARCHAR2` (Oracle cannot compare LOBs with `=`). Metadata and attributes are `CLOB`. |
| `oauth2_authorization_consent` | Framework consent table | Created, not used (consent is never required) |
| `client_directory_config` | One row per application: directory type and settings | `directory_type` is `REMOTE` or `JDBC` (check constraint). `enabled` is `NUMBER(1)`. `claims_mapping` exists but is not read by the code. |
| `client_audience` | Which audience(s) a client's tokens carry | Primary key (`client_id`, `audience`) |
| `resource_server` | Registered APIs: audience, their introspection client, enabled | Audience is unique |
| `auth_session` | One row per session: subject, client, times, revoked time, IP | Absolute expiry in `expires_at` |
| `refresh_token_history` | SHA-256 of replaced refresh tokens | For reuse detection |
| `audit_event` | Security events | Identity primary key. `detail` is `CLOB`, trimmed to 500 characters. No passwords or tokens. |
| `signing_key` | Metadata table for key rotation | Created, not used by the code. Keys come from the keystore. |
| `client_handoff_target` | Source application lists the targets it may send users to | Primary key (`source_client_id`, `target_client_id`) |
| `client_handoff_accept` | Target application lists the sources it accepts | Primary key (`target_client_id`, `source_client_id`) |
| `handoff_code` | One-time hand-off codes (hash only) | `used_at`, `expires_at`. `context_value` and `roles` are wiped on use. |
| `SPRING_SESSION`, `SPRING_SESSION_ATTRIBUTES` | Shared browser login sessions of the central page | Same layout as the Spring Session Oracle script, wider `PRINCIPAL_NAME` |

Migrations: `V1` framework tables, `V2` indexes and platform tables, `V3` directory extras and `client_audience`, `V4` session history, `V5` Spring Session, `V6` hand-off. The JVM runs in UTC so stored timestamps are identical on every node. Booleans are `NUMBER(1)` because only Oracle 23ai has a `BOOLEAN` type.

Housekeeping: `CleanupJob` runs every hour (`authserver.cleanup.interval`) on every node and deletes authorizations whose every token expired more than `retention` (1 day) ago, expired sessions, old rotation hashes and hand-off codes, and prunes in-memory rate-limit counters. It only removes rows that are already dead, so running it on several nodes is harmless. Spring Session removes expired login sessions itself.

## 10. Security filter chains

Spring picks the first chain whose matcher fits the request.

| Order | Chain | Matches | Authentication | Notes |
|---|---|---|---|---|
| -1 | `adminSecurityFilterChain` | `/admin/**` | Opaque bearer token, checked **locally** against the authorization store by `LocalOpaqueTokenIntrospector` | Only `client_credentials` tokens are accepted, so a user's token can never call an admin endpoint. `/admin/sessions/**` needs `SCOPE_auth.revoke`. `/admin/apps/**` and `/admin/resource-servers/**` need `SCOPE_auth.admin`. Everything else under `/admin` is denied. Stateless, no CSRF. |
| 0 | `handoffSecurityFilterChain` | `/oauth2/handoff` | None at the filter level | The controller authenticates the client itself with Basic and checks the user token. Stateless, no CSRF. |
| 1 | `authorizationServerSecurityFilterChain` | Framework protocol endpoints | Client authentication per endpoint | `DirectoryClientBindingFilter` runs before authorization. Browser requests that are not signed in go to `/login`. Custom converters and providers are plugged in here (see the [Developer guide](05-developer-guide.md)). |
| 2 | `defaultSecurityFilterChain` | everything else | Form login against the directory | Permits `/login`, `/actuator/health/**`, `/error`. `/actuator/prometheus` only from the monitoring addresses. Everything else needs a login. |

Headers on every chain: `Content-Security-Policy: default-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'`, `Referrer-Policy: no-referrer`, frame denial. HSTS is added for HTTPS requests. CORS is closed unless `authserver.cors.allowed-origins` lists origins; then only `/oauth2/token` and `/oauth2/revoke` accept `POST` from them, without credentials.

`DirectoryClientBindingFilter`: if a browser is signed in for application A and arrives at `/oauth2/authorize` for application B, the login is dropped and the user must sign in again, so `A:1001` never silently receives tokens for B.

## 11. Login limits

`AttemptLimiter` counts **wrong-password** results in sliding windows, in memory on each node:

| Counter | Default limit | Window |
|---|---|---|
| Per source address | 30 failures | 10 minutes |
| Per user and application | 5 failures | 15 minutes |
| Per application | 300 failures | 10 minutes |

A correct password clears that user's failures (not the address's). A throttled request is answered with `429 too_many_attempts` and `Retry-After`. The counters are per node, so the effective limit is `limit x nodes`. The per-user limit also lets someone who knows a username lock that user out for the window, which is the usual trade-off. A memory guard stops creating new counters beyond 200,000 keys.

## 12. Errors

Token endpoint errors are JSON `{"error": "...", "error_description": "..."}` with `Cache-Control: no-store` (handled by `TokenErrorResponseHandler`):

| Error | HTTP | Notes |
|---|---|---|
| `invalid_client` | 401 | `WWW-Authenticate: Basic realm="auth-server"` |
| `server_error` | 500 | |
| `temporarily_unavailable` | 503 | `Retry-After: 5`. Description `directory_unavailable` |
| `too_many_attempts` | 429 | `Retry-After` with the seconds to wait |
| everything else (`invalid_grant`, `invalid_request`, `invalid_scope`, `unauthorized_client`, `unsupported_grant_type`) | 400 | `invalid_grant` descriptions: `account_locked`, `account_disabled`, `password_expired`, or "Invalid username or password." |

Hand-off code endpoint errors: `401 invalid_client`, `400 invalid_request`, `401 invalid_token` (unknown or inactive subject token), `403 access_denied` (token of another client, not a user token, or "This hand-off is not allowed" for every link problem, which does not reveal which applications exist).

Admin endpoint errors: `400 invalid_request` (validation), `409 conflict` (already exists), plus the standard `401` and `403` of the resource server filter.

## 13. Audit and metrics

Audit rows go to `audit_event` and to the application log as `AUDIT type=... client=... subject=... outcome=...`. A failure to write the row is logged and never breaks the login.

| Event type | Written when |
|---|---|
| `LOGIN` | A sign-in succeeded (`detail` = `form` or `app_login`) |
| `LOGIN_FAILED` | Any failed sign-in (invalid input, throttled, no directory, invalid credentials, locked, disabled, expired, directory error) |
| `REFRESH`, `REFRESH_DENIED`, `REFRESH_REUSE` | Refresh outcomes. `REFRESH_REUSE` means a replaced token came back after the grace period. |
| `REVOKE`, `REVOKE_ALL` | One session revoked, or all sessions of a user |
| `INTROSPECT_DENIED` | A caller asked about a token not meant for it, or is not a registered API |
| `CLIENT_REGISTERED`, `RESOURCE_SERVER_REGISTERED`, `CLIENT_SECRET_ROTATED` | Onboarding |
| `DIRECTORY_ENABLED`, `DIRECTORY_DISABLED`, `RESOURCE_SERVER_ENABLED`, `RESOURCE_SERVER_DISABLED` | Switches |
| `HANDOFF_LINKS_CHANGED`, `HANDOFF_ISSUED`, `HANDOFF_DENIED`, `HANDOFF_REDEEMED`, `HANDOFF_REDEEM_FAILED` | Hand-off |

Metrics at `/actuator/prometheus`:

| Metric | Meaning |
|---|---|
| `authserver_introspection_seconds{outcome=active|inactive|denied|unknown|error}` | Latency and count of introspection calls |
| `authserver_events_total{type,outcome}` | One count per audit event |
| `http_server_requests_seconds` | Request latency and status |

Suggested alerts: `REFRESH_REUSE` above 0, a rising `LOGIN_FAILED` rate, `503` on the token endpoint (a directory is down), introspection p95 above 100 ms.

## 14. Configuration reference

All settings are under the `authserver` prefix unless noted. Environment variables take precedence over the file.

| Setting | Default | Env variable | Meaning |
|---|---|---|---|
| `spring.datasource.url` | `jdbc:oracle:thin:@//localhost:1521/FREEPDB1` | `DB_URL` | JDBC URL (`host:port/SERVICE_NAME`) |
| `spring.datasource.username` | `authserver` | `DB_USER` | Also the schema Flyway creates tables in |
| `spring.datasource.password` | none (required) | `DB_PASSWORD` | |
| `server.servlet.session.cookie.secure` | `true` | `SESSION_COOKIE_SECURE` | `false` only for plain-http local work |
| `spring.session.timeout` | `30m` | | Login session idle time |
| `issuer` | `http://localhost:9000` | `AUTH_ISSUER` | Public base URL. Must match `iss`. Use the HTTPS URL in production. |
| `signing.keystore-location` | empty | `SIGNING_KEYSTORE` | PKCS12 keystore (for example `file:/path/signing.p12`) |
| `signing.keystore-password` | empty | `SIGNING_KEYSTORE_PASSWORD` | |
| `signing.key-alias` | `auth-signing` | `SIGNING_KEY_ALIAS` | Active signing key |
| `signing.allow-ephemeral` | `false` | | `true` generates a throwaway key at startup. Dev only. |
| `signing.published-key-aliases` | `[]` | | Extra public keys served in the JWKS (rotation) |
| `bootstrap.enabled` | `false` | | Seed the machine clients listed in `bootstrap.clients` if missing |
| `directory.connect-timeout` | `3s` | | Reaching a verify service or app database |
| `directory.read-timeout` | `5s` | | Waiting for its answer |
| `directory.jdbc-pool-size` | `3` | | Connections per application database |
| `directory.config-refresh` | `60s` | | How often directory config changes are picked up |
| `session.idle` | `1h` | | Refresh token life, applied at registration |
| `session.absolute` | `10h` | | Hard cap from login |
| `session.reuse-grace` | `10s` | | Retry window after a rotation |
| `limits.ip-failures` / `user-failures` / `client-failures` | `30` / `5` / `300` | | Failed logins per window |
| `limits.short-window` / `user-window` | `10m` / `15m` | | Windows |
| `cleanup.interval` / `retention` | `PT1H` / `1d` | | Housekeeping |
| `cors.allowed-origins` | empty | | Comma-separated browser origins for `/oauth2/token` and `/oauth2/revoke`. Empty means none. |
| `metrics.allowed-addresses` | `127.0.0.1,::1` | | Addresses or CIDRs allowed to read `/actuator/prometheus` |
| `handoff.code-ttl` | `60s` | | Hand-off code life |
| `handoff.max-context-length` | `2048` | | Capped at 2048 by the column size |
| `secrets.<ref>` | none | `AUTHSERVER_SECRETS_<REF>` | The value behind a `verify_secret_ref` or `jdbc_secret_ref` |

Important behaviours:

- `session.idle` is applied to clients registered by the admin API or the dev seed. A client created by hand in SQL carries its own token settings.
- `signing.allow-ephemeral` must be `false` outside local development, and the server refuses to start with no key configured.
- **Secrets** (database password, keystore password, every directory secret) come from environment variables or a secret store, never from the repository. With HashiCorp Vault, load a KV path into `authserver.secrets.*`, `spring.datasource.password` and `authserver.signing.keystore-password` with Spring Cloud Vault. No code change is needed.

### 14.1 Signing key rotation

Access tokens are opaque, so rotating the key does **not** affect them. It affects only the signed ID tokens and the JWKS. Do it in three releases:

1. Add the new key (alias `auth-signing-2`) to the keystore and deploy to all nodes with `published-key-aliases: [auth-signing-2]`. It is published but not used yet.
2. After clients have refreshed their JWKS cache (a day is plenty), switch `key-alias` to `auth-signing-2` and set `published-key-aliases: [auth-signing]`.
3. After the longest ID token life, remove `published-key-aliases` and the old key.

### 14.2 Production signing key

```bash
keytool -genkeypair -alias auth-signing -keyalg RSA -keysize 3072 -validity 730 \
  -storetype PKCS12 -keystore signing.p12 -dname "CN=auth-server"
```

## 15. Security controls in place, and what is not built

In place:

- Client secrets hashed with the delegating encoder (bcrypt), shown once, never logged.
- PKCE required for browser sign-in. Opaque tokens. Refresh rotation with reuse detection.
- Login limits. Account state revealed only after a correct password. Timing of unknown user versus wrong password kept close (JDBC provider).
- Audience-checked introspection. Admin endpoints accept only client-credentials tokens with the right scope.
- Directory secrets by reference. HTTPS required for verify URLs. Redirects never followed. Passwords never logged or audited. Password arrays cleared after use.
- Security headers, CORS closed by default, `/actuator` closed except health and metrics from the monitoring network.
- Strict request parsing on the custom grants (body only, no repeats, no unknown parameters).

Not built (design options only, do not describe them to clients as available):

- Signed (JWT) access tokens as an option per client, with local validation in the API.
- Hand-off requested by a service with its own credentials and no user token (the current endpoint requires a signed-in user's token and refuses a link from an application to itself).
- Direct sign-in through Active Directory, ADFS or Entra ID as an identity provider.
- Single sign-on across applications.
- Admin calls to edit or delete an application, change its redirect URIs, audiences or directory settings (use SQL today).
- A shared store for login-limit counters.

## 16. Companion components

### 16.1 Gateway (`auth-gateway`)

Spring Cloud Gateway (MVC) with Spring Security `oauth2Login` and a **server-side session in Redis** (`gateway:session` namespace). The browser holds only an `HttpOnly` session cookie (`GWSESSION`) and a readable `XSRF-TOKEN` cookie.

| Item | Detail |
|---|---|
| Login | `/oauth2/authorization/auth` starts the authorization code flow with PKCE. User identity comes from the signed ID token alone (no `/userinfo` call). |
| 401 not redirect | `/api/**`, `/bff/**` and `/me/**` answer 401 without a session, so the Angular app can start the login itself. |
| Token relay | Routes use `StripPrefix=1` and `TokenRelay=`, so `/api/demo/x` reaches the API as `/demo/x` with `Authorization: Bearer <access token>`. |
| Header stripping | `Cookie`, `Authorization`, `X-User-Id`, `X-User-Roles`, `X-Client-Id`, `X-Forwarded-User` are removed from the forwarded request by `StripIdentityHeadersFilter`. The real `Authorization` header is added by the token relay. |
| `GET /bff/user` | `200` with `subject`, `roles` and (for handed-off users) `handedOffFrom`, or `401` |
| `POST /bff/logout` | CSRF header required. Revokes the refresh token (or the access token for a handed-off user) at the Auth Server, then ends the session. `204`. |
| Hand-off entry | With `gateway.handoff.enabled=true`: any `GET` with `?handoff=<code>` redeems the code, starts a fresh session, stores the context and redirects to the same URL without the code. A bad code gets a plain `403`. |
| `POST /me/context` | Returns the hand-off context once, then `204` |
| CSRF | `XSRF-TOKEN` cookie readable by Angular, which sends `X-XSRF-TOKEN` |

Gateway settings: `GATEWAY_CLIENT_ID`, `GATEWAY_CLIENT_SECRET`, `AUTH_ISSUER`, `REDIS_HOST`, `REDIS_PORT`, `REDIS_PASSWORD`, `REDIS_SSL`, `SESSION_COOKIE_SECURE`, `FORWARD_HEADERS=framework` (behind a TLS-terminating load balancer), `POST_LOGIN_URL`, `HANDOFF_ENABLED`, `HANDOFF_SCOPE`, and the route target URLs.

### 16.2 API library (`auth-introspection-client`)

A servlet filter and cache that validates bearer tokens with `/oauth2/introspect`. No Spring Security needed.

```yaml
auth:
  client:
    introspection-uri: https://auth.example.com/oauth2/introspect
    client-id: orders-api
    client-secret: ${ORDERS_API_AUTH_SECRET}
    required-audience: orders-api   # optional second check
    max-cache-ttl: 60s              # how long a positive answer is reused
```

| Situation | Result |
|---|---|
| No or malformed `Authorization: Bearer` | `401 invalid_request` |
| Token inactive, expired, revoked or not for this API | `401 invalid_token` |
| Auth Server unreachable and token not cached | `503` with `Retry-After` (fails closed) |
| Same token within the cache time | Answered locally |

Defaults: connect timeout 2 s, read timeout 3 s, positive cache 60 s (never past the token's expiry), negative cache 5 s, 10,000 cache entries, excluded paths `/actuator/health/**` and `/error`. The cache key is a hash of the token. In controllers, `CurrentUser.require()` gives the `userId`, `roles` and `hasRole(...)`, and `isService()` for service tokens.

### 16.3 Java 8 edition (`auth-introspection-client-legacy`)

For APIs that cannot use the Java 21 library (Java 8, `javax.servlet`, old Spring). It has the same behaviour, the same settings and the same package, with a core with **no Spring and no runtime dependency** beyond the servlet API.

| | Java 21 edition (`auth-introspection-client`) | Java 8 edition (`auth-introspection-client-legacy`) |
|---|---|---|
| Java | 21 or later | 8 or later (class files version 52) |
| Servlet API | `jakarta.servlet` (Spring Boot 4) | `javax.servlet` 3.0 or later |
| Wiring | Spring Boot auto-configuration | Spring Boot 2.x: optional auto-configuration inside the jar (add the dependency and the properties). Plain WAR or Boot 1.x: `web.xml` filter or manual registration |
| Settings | `auth.client.*` in `application.yml` | Same names. Spring Boot 2.x: from the Spring Environment. Otherwise: system properties, environment variables (`AUTH_CLIENT_*`) or filter init-params |
| `CurrentUser.get()` | `Optional<AuthenticatedUser>` | `AuthenticatedUser` or `null` |
| HTTP and JSON | Spring `RestClient` | `HttpURLConnection` and a small built-in JSON reader |
| Logging | SLF4J | `java.util.logging` |

Use one edition per application, never both. Path exclusions ignore any path that contains `..`, `;`, `%`, `\`, `//` or `/./`, so a crafted path cannot slip past an exclusion such as `/actuator/health/**`.

## 17. Verification status

The behaviours in this page come from reading the code. The sign-in, token, refresh, revoke and gateway flows have been run by the project team on a local setup (log evidence exists for central login, `app_login`, token exchange and the gateway). The integration test class `FlowsIT` (six scenarios, needs Docker) and the hand-off flow have not been confirmed as run. Treat the hand-off section as implemented but not yet proven end to end.
