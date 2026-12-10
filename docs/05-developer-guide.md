# Auth Server: Developer Guide

**Audience:** developers who will read, change or debug the Auth Server and the gateway.
**Read first:** [Functional flows](01-functional-flows.md) and the [Technical reference](02-technical-reference.md). This page explains **how the code is built and why**.

> **Package names.** The reference code uses `com.example.authserver` (gateway: `com.example.gateway`). Your own copy may use another root package (for example `com.rsa.eis`, application name `EnterpriseIdentityService`). Class and folder names below are relative to the root package, so they stay the same.

---

## 1. The one idea to remember

We use Spring Authorization Server (SAS) for everything the OAuth 2.0 and OpenID Connect specifications define. We **plug in** only what is ours:

| Our part | How it plugs in |
|---|---|
| Users live in each application, not here | `UserDirectoryProvider` (REMOTE or JDBC), reached through `DirectoryLoginService` |
| Login form and `app_login` | `DirectoryAuthenticationProvider`, `AppLoginAuthenticationProvider` |
| Refresh re-checks the user | `DirectoryRefreshTokenAuthenticationProvider` wraps SAS's refresh provider |
| Sessions, revoke-all, reuse detection | `SessionTrackingAuthorizationService` wraps SAS's `JdbcOAuth2AuthorizationService` |
| Token claims | `AccessTokenClaimsCustomizer` |
| Audience-checked introspection | `AudienceCheckingIntrospectionProvider` wraps SAS's introspection provider |
| Hand-off | `HandoffController` + `HandoffAuthenticationProvider` (custom grant) |
| Onboarding | `AdminOnboardingController` + `OnboardingService` |

Rule of thumb: **do not reimplement a protocol rule. Wrap or customise SAS**. When a behaviour looks odd, first find the SAS class that does it (section 12).

## 2. Run it and build it

Prerequisites: JDK 21 (or newer), Maven, Docker (Oracle and the tests).

```bash
docker compose up -d                                           # Oracle 23ai Free (1-2 minutes the first time)
mvn spring-boot:run -Dspring-boot.run.profiles=dev             # port 9000
mvn test                                                       # unit tests
mvn verify                                                     # also integration tests (FlowsIT, needs Docker)
```

| Thing | Value |
|---|---|
| Database | user `authserver`, service `FREEPDB1`. Override with `DB_URL`, `DB_USER`, `DB_PASSWORD`. Flyway creates every table at startup. |
| `dev` profile | ephemeral signing key, demo clients and demo directory (section 11). **Never in production.** |
| Dev login test | `http://localhost:9000/oauth2/authorize?...` with a registered client, or use the Postman collection |
| Cookie flag | `SESSION_COOKIE_SECURE=false` when working over plain `http` |

## 3. Code map

```
com.example.authserver
├── AuthServerApplication            entry point; forces the JVM to UTC
├── config/
│   ├── AuthorizationServerConfig    the four security filter chains, JWKS, stores, beans
│   └── AuthServerProperties         every `authserver.*` setting (typed)
├── login/                           central login page and the shared credential check
│   ├── DirectoryLoginService        THE one place credentials are checked (form and app_login)
│   ├── DirectoryAuthenticationProvider   adapter for the form login
│   ├── DirectoryClientBindingFilter      a login belongs to one application
│   ├── LoginController, LoginSupport     /login page, messages
│   ├── LoginDetails, LoginDetailsSource  client id + IP captured at login
│   └── LoginFailureHandler               failure -> /login?error=<code>
├── grant/                           custom grants and token error handling
│   ├── AppLogin*                    converter, token, provider, grant type
│   ├── Handoff*                     converter, token, provider, grant type
│   └── TokenErrorResponseHandler    JSON errors, status codes, Retry-After
├── refresh/
│   ├── DirectoryRefreshTokenAuthenticationProvider   reuse check, absolute limit, directory re-check
│   └── FreshUserHolder              hands the fresh roles to the claims customizer
├── session/
│   ├── SessionTrackingAuthorizationService   wraps the authorization store
│   ├── SessionRevocationService              revoke one, revoke by id, revoke all of a user
│   ├── SessionRepository                     auth_session and refresh_token_history SQL
│   └── TokenHash                             SHA-256 helper
├── token/
│   ├── AccessTokenClaimsCustomizer           aud, roles, dir, uid, src
│   └── ClientAudienceRepository              client_audience lookup (cached)
├── directory/                       how we reach an application's users
│   ├── UserDirectoryProvider        interface: authenticate(), loadById()
│   ├── RemoteVerifyProvider         HTTP verify and status calls
│   ├── JdbcDirectoryProvider        read-only SQL
│   ├── DirectoryProviderRegistry    creates and refreshes providers from client_directory_config
│   ├── DirectoryConfig(+Repository), DirectoryType
│   ├── AuthContext, AuthResult, AuthStatus, UserInfo
│   ├── PasswordVerifier(s)          BCRYPT / DELEGATING
│   ├── SecretResolver               reference name -> secret value
│   └── DirectoryUnavailableException
├── handoff/                         hand-off code issuing and storage
├── introspection/                   audience check, resource_server repository
├── admin/                           onboarding and revoke APIs, local token introspector
├── logout/RevokingOidcLogoutAuthenticationProvider
├── ratelimit/                       AttemptLimiter, TooManyAttemptsException
├── audit/AuditService               audit_event rows, log line, metric
├── cleanup/CleanupJob               hourly housekeeping
├── bootstrap/BootstrapClientsRunner optional seeding of machine clients
├── util/TtlCache
└── dev/                             DevSeedRunner, DemoDirectoryController, DevSecurityConfig (dev profile only)
resources/
├── application.yml, application-dev.yml
├── db/migration/V1..V6__*.sql
└── templates/login.html
```

## 4. Request walkthroughs

Each walkthrough names the classes in the order they run.

### 4.1 `app_login` (own login screen)

`POST /oauth2/token` with `grant_type=app_login`

1. Security chain 1 runs client authentication (Basic or body). Wrong secret gives `invalid_client` through `TokenErrorResponseHandler`.
2. **`AppLoginAuthenticationConverter`** parses the request. It is strict: body only, no query string, no repeated or unknown parameter, length limits, at most 20 scopes. It builds an `AppLoginAuthenticationToken` that still holds the clear password in a `char[]`.
3. **`AppLoginAuthenticationProvider`** checks the client holds `app_login` and used a secret, checks the scopes are registered (and that `openid` and `auth.*` are not asked for), and calls `DirectoryLoginService.authenticate(...)`.
4. **`DirectoryLoginService`**: input limits, `AttemptLimiter` (check, then record), `DirectoryProviderRegistry.forClient(clientId)`, then `provider.authenticate(...)`. It maps the result to a principal or an exception, audits `LOGIN` or `LOGIN_FAILED`, and clears the password array.
5. The provider builds the authorization (principal name `clientId:userId`, a `FactorGrantedAuthority` for password so the ID token's `auth_time` works) and asks the SAS token generators for an access token and a refresh token.
6. **`AccessTokenClaimsCustomizer`** adds `aud`, `roles`, `dir`, `uid`.
7. The authorization is saved through **`SessionTrackingAuthorizationService.save`**, which strips `LoginDetails` from the stored principal (section 13) and writes `auth_session`.

### 4.2 Central login page

`GET /oauth2/authorize` then `/login` then `POST /login`

1. Chain 1: not signed in, so SAS redirects to `/login`. **`DirectoryClientBindingFilter`** remembers the client id from the saved request.
2. `LoginController` shows the form only when the sign-in came from a registered client.
3. `POST /login` is handled by chain 2's `formLogin` with **`DirectoryAuthenticationProvider`**, which calls the same `DirectoryLoginService`. Failures go to **`LoginFailureHandler`**, which maps them to the codes the page translates to messages.
4. After login the browser returns to `/oauth2/authorize`. If the client id differs from the one the login is bound to, the filter drops the login and starts again.
5. SAS issues the code. The gateway then calls `POST /oauth2/token` (`authorization_code`) and the flow continues as in 4.1, steps 5 to 7.

### 4.3 Refresh

`POST /oauth2/token`, `grant_type=refresh_token`

1. **`DirectoryRefreshTokenAuthenticationProvider`** runs before SAS's own provider (SAS's provider is its delegate).
2. Reuse check: if the presented token is in `refresh_token_history` and older than the grace period, revoke the session and audit `REFRESH_REUSE`. Inside the grace period it is refused quietly.
3. Absolute lifetime check against `auth_session.expires_at`.
4. Directory re-check by `loadById`. Missing or disabled: revoke the session (`REFRESH_DENIED`). `DirectoryUnavailableException`: throw `temporarily_unavailable` **before** the token is consumed.
5. The fresh roles are passed to the claims customizer through **`FreshUserHolder`** (a thread-local, cleared in a `finally`).
6. SAS rotates (`reuseRefreshTokens(false)`). `SessionTrackingAuthorizationService.save` notices the replaced refresh token and records its hash.

### 4.4 Introspection

`POST /oauth2/introspect` goes through **`AudienceCheckingIntrospectionProvider`**: the delegate answers, then the caller must be an enabled `resource_server` and the token's `aud` must contain its audience, else `{"active":false}` and `INTROSPECT_DENIED`. A Micrometer timer records the outcome.

### 4.5 Hand-off

1. `POST /oauth2/handoff` (chain 0, no filter authentication) is handled by **`HandoffController`**: it checks the client's Basic credentials itself, then calls **`HandoffService.issue`**, which validates the subject token, the source and the agreed link, creates a 256-bit code and stores its SHA-256 in `handoff_code` through **`HandoffRepository`**. A client registered as an issuer (`handoffIssuerFor`, table `client_handoff_issuer`) goes to **`HandoffService.issueOnBehalf`** instead: the subject token must be another client's active `client_credentials` token, the roles must be within `client_handoff_role` for that source, the limit `max-issues-per-minute` is counted from `handoff_code`, and the row is stored with `issued_by` and `asserted = 1`. On redeem, `HandoffAuthenticationProvider` passes `asserted` to the token context (`HandoffGrant.ASSERTED_ATTRIBUTE`) and `AccessTokenClaimsCustomizer` adds the `asserted` claim. Migration: `V7__handoff_on_behalf.sql`. Unit tests: `HandoffServiceOnBehalfTest`.
2. Redemption is `POST /oauth2/token` with `grant_type=handoff`: **`HandoffAuthenticationConverter`**, then **`HandoffAuthenticationProvider`**: conditional `UPDATE ... SET used_at` (only the winner of a race proceeds), checks the code was meant for this client, wipes context and roles, re-checks the link, builds an authorization with principal `source:userId`, adds the `src` claim, issues an access token only. The response extras (`sub`, `src`, `roles`, `context`) are added as additional parameters by the provider.

### 4.6 Admin onboarding

`AdminOnboardingController` is thin. **`OnboardingService`** validates the spec, saves the `RegisteredClient` through the SAS repository, and writes the directory, audience and hand-off rows. It generates the secret (random), stores only the encoded value and returns the clear value once.

## 5. The four filter chains

Defined in `AuthorizationServerConfig`. Spring uses the first chain that matches, so **order matters**.

| Order | Bean | Matches | Why separate |
|---|---|---|---|
| -1 | `adminSecurityFilterChain` | `/admin/**` | Needs bearer-token authentication (local opaque token check), stateless, no CSRF. |
| 0 | `handoffSecurityFilterChain` | `/oauth2/handoff` | The controller authenticates the client itself. |
| 1 | `authorizationServerSecurityFilterChain` | SAS endpoints | Protocol endpoints with our converters and providers. |
| 2 | `defaultSecurityFilterChain` | everything else | Login page, form login, actuator. |

**Why `/admin` and `/oauth2/handoff` have their own chains:** the SAS chain is limited to the framework's endpoints (`getEndpointsMatcher()`). The admin API needs bearer-token authentication and the hand-off endpoint authenticates the client in its controller, so neither fits the SAS chain. Keep their matchers more specific than the default chain.

## 6. Extension points

| I want to... | Do this |
|---|---|
| **Add a new directory type** (for example LDAP) | Implement `UserDirectoryProvider` (`authenticate`, `loadById`). Add the type to `DirectoryType` and the constraint in migration (new `V7` altering `ck_client_directory_type`). Create it in `DirectoryProviderRegistry`. Add the fields to `client_directory_config` and `OnboardingService.DirectorySpec`. Keep the rules: `DirectoryUnavailableException` for outages, one answer for unknown user and wrong password. |
| **Add a claim to access tokens** | Edit `AccessTokenClaimsCustomizer`. Keep claims small. They are returned by introspection. Add a test. |
| **Add a new custom grant** | Copy the `AppLogin*` set: grant type constant, `Authentication` token, converter, provider. Register the converter and provider in chain 1 inside `AuthorizationServerConfig`. **Do not expose the converter or provider as `@Bean`** (section 13). Allow the grant name in `OnboardingService`'s list. |
| **Add an admin call** | Add a method to `AdminOnboardingController`, logic in `OnboardingService`, an audit event, a matcher in chain -1 (otherwise it is denied), and a section in the Admin API page. |
| **Change token lifetimes** | Per client: `TokenSettings` in `OnboardingService.registerApp` for new clients. For existing clients update `oauth2_registered_client.token_settings`. Idle time: `authserver.session.idle`. |
| **Change login limits** | `authserver.limits.*`. For a shared counter (all nodes) replace `AttemptLimiter`'s storage with Redis or a table. Keep its three keys. |
| **Add an audit event** | `AuditService.record(type, clientId, subject, outcome, ip, detail)`. Keep `detail` short and free of secrets. The metric `authserver.events{type,outcome}` appears automatically. |
| **Add a database change** | New `V7__name.sql`. **Never edit an applied migration.** Oracle rules: `VARCHAR2` for anything compared with `=`, `CLOB` for large text, `NUMBER(1)` for booleans, no empty-string values (Oracle stores `''` as `NULL`). |
| **Add a gateway route** | `application.yml` of the gateway: `uri`, `Path=/api/<app>/**`, filters `StripPrefix=1`, `TokenRelay=`. |

## 7. Data and queries cheat sheet

```sql
-- Recent audit events
SELECT event_time, event_type, client_id, subject, outcome, ip_address, detail
  FROM audit_event ORDER BY id DESC FETCH FIRST 50 ROWS ONLY;

-- Active sessions of a user (subject = clientId:userId)
SELECT * FROM auth_session WHERE subject = 'ilounge:1001' AND revoked_at IS NULL;

-- Directory configuration and whether it is enabled
SELECT client_id, directory_type, enabled, verify_url FROM client_directory_config;

-- Audiences of a client, and registered APIs
SELECT * FROM client_audience WHERE client_id = 'ilounge';
SELECT * FROM resource_server;

-- Hand-off links
SELECT * FROM client_handoff_target;
SELECT * FROM client_handoff_accept;
```

Column names in `auth_session` and the other tables are in `src/main/resources/db/migration`. Check them there before relying on this page.

## 8. Testing

| Test | Location | Notes |
|---|---|---|
| `AppLoginAuthenticationConverterTest` | `test/.../grant` | Unit: strict parameter rules |
| `AttemptLimiterTest` | `test/.../ratelimit` | Unit: windows and limits |
| `FlowsIT` | `test/.../it` | Integration with Testcontainers (Oracle Free). Scenarios: a client-credentials token is visible only to its own API; app login, refresh reuse and logout; logout revokes the access token; wrong password and locked account; admin revoke-all ends every session; onboarding registers an API that can introspect. Needs Docker. |

The integration test class has not been confirmed as run by the project team. Run `mvn verify` once and fix what it reports before relying on it.

Manual testing: import the Postman collection and environment from the repository. Order: get admin token, register API, register app, app login, call introspection, refresh, revoke, revoke-all.

Missing tests worth adding: hand-off end to end, the directory unavailable path on refresh, onboarding validation cases, and `AudienceCheckingIntrospectionProvider` denial cases.

## 9. Debugging

| Symptom | Where to look |
|---|---|
| Any login failure | Log lines `AUDIT type=LOGIN_FAILED ... detail=...` and the `audit_event` table. The detail names the reason (throttled, no directory, invalid credentials, locked, directory error). |
| 403 with `WWW-Authenticate: Bearer` on `/oauth2/token` | A converter or provider was exposed as a Spring bean and Spring Security's bearer filter picked it up. Make it a plain object created inside `AuthorizationServerConfig`. |
| 500 at the code exchange mentioning an unsupported type / `LoginDetails` | Jackson allowlist rejected `LoginDetails` in the stored principal. `SessionTrackingAuthorizationService.save` must call `withoutLoginDetails`. Do not remove it. |
| Login always "temporarily unavailable" | Directory log lines. Causes: URL not https, secret property missing, timeout, non-200 from the verify service. |
| Redirect loop between gateway and `/login` | The client id at `/oauth2/authorize` differs from the one the session is bound to, or cookies are blocked (check `SameSite` and `Secure` flags when you test over plain http). |
| Browser shows a login button again after a successful login | Cross-origin cookie problem between the UI and the gateway: gateway CORS list (`gateway.cors-origins`) and `withCredentials: true` in Angular. |
| Token valid at the Auth Server but the API says 401 | Audience mismatch, API disabled, or the API's own credentials. Introspect by hand with the API's credentials. |
| Differences between nodes | Per-node caches (directory config 60 s, audience 30 to 60 s) and per-node rate-limit counters. Wait one minute before concluding. |

Turn on `logging.level.org.springframework.security=DEBUG` temporarily to see which filter chain handled a request. Remember it logs request details. Do not use it with real users.

## 10. Rules for code changes

1. **No secrets in code, config files, logs or tests** (except the dev demo values). Secrets by reference only.
2. **No passwords or tokens in logs or audit rows.** Hash or omit. Use `TokenHash` for correlation.
3. **Fail closed.** A directory problem is `DirectoryUnavailableException`, never "invalid password" and never "success".
4. **Same answer for unknown user and wrong password.** Account state is shown only after the password was right.
5. **One credential check.** New login paths go through `DirectoryLoginService` so limits, audit and mapping apply.
6. Bookkeeping that must not break a login (session tracking, audit) catches and logs its own errors.
7. Every new endpoint: decide its chain, its authentication, its audit event and its row in the docs.
8. Migrations are append-only.
9. Do not add a dependency for something SAS or Spring already does.

## 11. The dev profile

`DevSeedRunner` (dev only) creates these demo clients. All values are **for local work only**:

| Client | Secret | Purpose |
|---|---|---|
| `demo-ui` | `demo-ui-secret` | Application with `app_login`, directory `demo-dir` |
| `demo-gateway` | `demo-gateway-secret` | Gateway with the central login page. Redirect `http://localhost:8090/login/oauth2/code/auth`. |
| `demo-app2` | `demo-app2-secret` | Hand-off target of `demo-ui`, scope `app2.ui` |
| `demo-service` | `demo-service-secret` | `client_credentials` |
| `demo-api` | | Registered API (audience `demo-api`) |
| `platform-admin` | `platform-admin-secret` | Scope `auth.admin` |

The demo directory (`DemoDirectoryController`, shared key `dev-key` for reference `demo-dir`) holds `alice` / `alice-pass` (id 1001, USER), `bob` / `bob-pass` (1002, ADMIN and USER) and `carol` / `carol-pass` (1003, locked). Use the Postman collection to drive everything.

## 12. Where the framework does the work

| Behaviour | Spring class to read |
|---|---|
| Authorization code flow, PKCE, redirects | `OAuth2AuthorizationEndpointFilter`, `OAuth2AuthorizationCodeRequestAuthenticationProvider` |
| Token endpoint | `OAuth2TokenEndpointFilter`, `OAuth2AuthorizationCodeAuthenticationProvider`, `OAuth2RefreshTokenAuthenticationProvider`, `OAuth2ClientCredentialsAuthenticationProvider` |
| Client authentication | `ClientSecretAuthenticationProvider` |
| Introspection | `OAuth2TokenIntrospectionAuthenticationProvider` |
| Revoke | `OAuth2TokenRevocationAuthenticationProvider` |
| OIDC logout, discovery | `OidcLogoutAuthenticationProvider` (we wrap it), `OidcProviderConfigurationEndpointFilter` |
| Stores | `JdbcRegisteredClientRepository`, `JdbcOAuth2AuthorizationService` (we wrap it) |

## 13. Pitfalls we already hit (do not repeat)

| Pitfall | Cause and rule |
|---|---|
| 403 on `/oauth2/token` for `app_login` | The converter was a Spring bean, and the bearer-token filter picked it up (the 403 carried `WWW-Authenticate: Bearer`). **Never make grant converters or providers beans.** `AuthorizationServerConfig` creates them and adds them to chain 1. |
| 500 when saving the authorization after login | `LoginDetails` in the principal is not on Jackson's allowlist. It is removed before storing (`withoutLoginDetails`). |
| Oracle comparing LOB columns | Token value columns are `VARCHAR2`, not `CLOB`. Oracle cannot use `=` on LOBs. |
| Empty string becomes `NULL` in Oracle | Use the `nz` helper pattern when reading, and never rely on `''` for "no value". |
| Booleans | `NUMBER(1)`. Only Oracle 23ai has `BOOLEAN`. |
| Different timestamps on nodes | The JVM is forced to UTC at start. Do not remove it. |
| Reusing a rotating refresh token | Clients must save the new token. The first retry inside 10 seconds is refused quietly, a later one revokes the session. |
| Client ids with `:` | The principal name is `clientId:userId` and is split at the first `:`. Registration refuses `:`. |
| Login page shown when opened directly | Intentional. It needs a sign-in that started at a registered application. |
| UI loses the session after login | Gateway and UI on different origins without CORS and credentials. |

## 14. The gateway code (`auth-gateway`, package `com.example.gateway`)

| Class | Job |
|---|---|
| `SecurityConfig` | `oauth2Login` with PKCE, ID-token-only user service, 401 instead of redirect for `/api/**`, `/bff/**`, `/me/**`, CSRF cookie, optional CORS, handoff filter ordering, logout |
| `BffController` | `GET /bff/user`, `POST /bff/logout` |
| `ContextController` | `POST /me/context` (returns the hand-off context once) |
| `GatewayProperties` | `gateway.*` settings |
| `TokenRevoker` | Calls the Auth Server's revoke endpoint at logout (refresh token, or access token for a handed-off user) |
| `StripIdentityHeadersFilter` | Removes identity headers from the browser request before relaying |
| `HandoffRedeemFilter` | Redeems `?handoff=<code>`, creates a new session, stores the context, redirects without the code, 403 on failure |
| Routes (`application.yml`) | `StripPrefix=1`, `TokenRelay=` per application |

Design rules: the browser never receives a token. The session is in Redis (`GWSESSION` cookie). The gateway forwards only an access token, never identity headers, and removes any identity header the browser tries to send.

## 15. The API library (`auth-introspection-client`)

`BearerTokenFilter` reads `Authorization: Bearer ...`, asks **`CachingTokenValidator`** (HTTP call to `/oauth2/introspect` with the API's own credentials, cache), puts the result in the request as `CurrentUser`, and answers `401` or `503` itself. Cache details: [Technical reference, section 16.2](02-technical-reference.md#162-api-library-auth-introspection-client).

The Java 8 edition (`auth-introspection-client-legacy`) is a rewrite of the same logic without Spring: `BearerTokenFilter` (a `javax.servlet.Filter`), `CachingTokenValidator`, `HttpTokenIntrospector` (JDK `HttpURLConnection`), `AuthClientConfig`, `MiniJson` and `AntPaths`, plus an optional Spring Boot 2.x auto-configuration (`com.example.authclient.spring.LegacyAuthAutoConfiguration`, registered in `spring.factories` and `AutoConfiguration.imports`) that builds the filter from `auth.client.*`. When you change one edition, change the other in the same pull request. Build and test it with `mvn verify`, or `./build.sh` where Maven Central cannot be reached.

## 16. Known gaps and ideas (not built)

| Gap | Note for whoever picks it up |
|---|---|
| JWT access tokens per application | Would need local validation in the API library with the JWKS, and a different revoke story (short life, or a deny list) |
| Active Directory, ADFS or Entra ID as a login source | Needs a new login path in chain 2 (an OIDC client inside the Auth Server) and a mapping from external identity to `clientId:userId` |
| Single sign-on across applications | `DirectoryClientBindingFilter` deliberately prevents it today |
| Edit and delete application calls | Add to `OnboardingService`, with audit |
| Hand-off by a service without a user token | `HandoffService` requires a user token from the source today |
| Shared rate-limit counters | Replace `AttemptLimiter`'s maps |
| Per-record ownership checks | Belong in each API, not here |
| Unused tables | `signing_key` and `client_directory_config.claims_mapping` exist but nothing reads them. Do not rely on them. |
