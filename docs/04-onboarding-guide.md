# Auth Server: Application Onboarding Guide

**Audience:** application teams (backend, UI, API owners) and the platform admin who registers them.
**Related pages:** [Functional flows](01-functional-flows.md) · [Admin API](03-admin-api.md) · [Technical reference](02-technical-reference.md)

This guide takes a new application from "nothing" to "users can sign in and the API accepts their tokens".

---

## 1. Pick your integration pattern

| Question | Pattern |
|---|---|
| Browser UI (Angular) and you are happy with the Auth Server's login page, with a gateway in front | **P1: Gateway + central login page** (grants `authorization_code`, `refresh_token`) |
| You want your own login screen | **P2: Own login screen** (grants `app_login`, `refresh_token`) |
| A system or partner calls your API with no user | **P3: Service client** (grant `client_credentials`) |
| Users arrive from another application | **P4: Hand-off target** (grant `handoff`, no user directory) |

Patterns combine. For example, an application can use P2 for its users and P3 for a batch job. The exact `grants` and `scopes` values for each pattern, with ready-to-copy examples, are in [Grants and scopes](06-grants-and-scopes.md). Every application with **P1 or P2** needs a **verify service** (section 7) or a read-only database view.

## 2. What you need before you start

| Item | Who provides it |
|---|---|
| A client id (for example `ilounge`) | You choose. Letters, digits, `.`, `_`, `-`; 2 to 99 characters; no `:` |
| The audience of each API that should accept your users' tokens | The API team (often the API's id) |
| For P1: the redirect address of your gateway (for example `https://ilounge.example.com/login/oauth2/code/auth`) | You |
| For P1 or P2 with a verify service: an HTTPS verify URL, a status URL and a shared key | You |
| Network path from the Auth Server nodes to your verify service | Network team |
| An administrator with the `auth.admin` client | Platform team |

## 3. Overview of the steps

```mermaid
flowchart TD
    A[1. Build the verify service] --> B[2. Register the API]
    B --> C[3. Set the shared key on the Auth Server]
    C --> D[4. Register the application]
    D --> E[5. Configure gateway or backend]
    E --> F[6. Protect the API]
    F --> G[7. Test]
    G --> H[8. Go live checklist]
```

## 4. Step 1: Build the verify service (P1 and P2)

See section 7 for the contract. In short, two endpoints that use **your own** user table and password rules. Protect them with the shared key header and expose them to the Auth Server only.

## 5. Step 2: Register your API (platform admin)

Do this once per API. The API's team receives the introspection secret.

```bash
ADMIN=$(curl -s -u platform-admin:platform-admin-secret -d grant_type=client_credentials \
  -d scope=auth.admin http://localhost:9000/oauth2/token | jq -r .access_token)

curl -s -X POST http://localhost:9000/admin/resource-servers \
  -H "Authorization: Bearer $ADMIN" -H "Content-Type: application/json" \
  -d '{ "id": "ilounge-api", "audience": "ilounge-api", "name": "iLounge API" }'
```

Response (shown once): `{ "clientId": "ilounge-api", "clientSecret": "..." }`. Hand the secret to the API team through your secret channel. They store it as an environment variable, never in the repository.

## 6. Step 3 and 4: Shared key and application registration (platform admin)

### 6.1 Set the shared key

Choose a long random value. Give it to the application team (they put it in their verify service as the expected `X-Auth-Server-Key`) and set it on **every Auth Server node** as an environment variable named after the reference:

| Reference in the registration | Environment variable |
|---|---|
| `ilounge-verify` | `AUTHSERVER_SECRETS_ILOUNGE_VERIFY` |

The rule: upper-case the reference and replace `-` with `_`. Restart or roll the nodes so they pick it up (secrets are read at runtime, but the variable must exist before the first login). Do this through your secret store (Vault, Kubernetes secret). The key must never be committed.

### 6.2 Register the application

**P2 (own login screen):**

```bash
curl -s -X POST http://localhost:9000/admin/apps \
  -H "Authorization: Bearer $ADMIN" -H "Content-Type: application/json" -d '{
    "clientId": "ilounge",
    "name": "iLounge",
    "grants": ["app_login", "refresh_token", "client_credentials"],
    "scopes": ["app", "auth.revoke"],
    "audiences": ["ilounge-api"],
    "directory": {
      "type": "REMOTE",
      "verifyUrl": "https://ilounge.example.com/auth/verify",
      "statusUrl": "https://ilounge.example.com/auth/status",
      "verifySecretRef": "ilounge-verify"
    }
  }'
```

**P1 (gateway and central login page):** use `authorization_code` and add the gateway's redirect address:

```json
{
  "clientId": "ilounge-gw",
  "name": "iLounge",
  "grants": ["authorization_code", "refresh_token"],
  "redirectUris": ["https://ilounge.example.com/login/oauth2/code/auth"],
  "scopes": ["openid", "app"],
  "audiences": ["ilounge-api"],
  "directory": { "type": "REMOTE", "verifyUrl": "...", "statusUrl": "...", "verifySecretRef": "ilounge-verify" }
}
```

**P3 (service client):** `"grants": ["client_credentials"], "scopes": ["orders.read"], "audiences": ["orders-api"]`, no directory.

**P4 (hand-off target):** `"grants": ["handoff"], "scopes": ["app2.ui"], "audiences": ["app2-api"], "acceptsHandoffFrom": ["app1"]`, no directory. Then the **source** needs `"handoffTargets": ["app2"]` and the `app_login` or `authorization_code` grant. Link them with the hand-off links call if the source already exists (see [Admin API, section 6](03-admin-api.md#6-hand-off-links)).

The response contains the **client secret, shown once**. Deliver it to the application team through the secret channel. If it is lost, rotate it.

Remember:

- Do not include `auth.` scopes except `auth.revoke`.
- A client that uses `auth.revoke` also needs the `client_credentials` grant (that is how it gets the revoke token).
- The `audiences` value must equal the `audience` of the API you registered. Otherwise the API sees the token as inactive.

## 7. The verify service contract

Two HTTPS endpoints. Both require the header `X-Auth-Server-Key: <shared key>`. Without it answer 401.

### 7.1 Verify login

`POST {verifyUrl}`

```json
{ "username": "alice", "password": "alice-pass", "clientId": "ilounge", "ipAddress": "10.1.2.3" }
```

**Always answer HTTP 200** with a status in the body:

```json
{ "status": "SUCCESS", "userId": "1001", "displayName": "Alice A", "roles": ["USER"], "active": true }
```

| `status` | Meaning | Extra fields |
|---|---|---|
| `SUCCESS` | Password correct and the account may sign in | `userId`, `displayName`, `roles`, `active` |
| `INVALID_CREDENTIALS` | Unknown user or wrong password (the same answer for both) | |
| `LOCKED` | Correct password but the account is locked | |
| `EXPIRED` or `MUST_CHANGE_PASSWORD` | Correct password but it must be changed in the application | |
| `DISABLED` | Correct password but the account is not active | |

Rules for your implementation:

- Apply **your own rules** here: password hashing, lockout counting, expiry. The Auth Server does not.
- Report `LOCKED`, `DISABLED` and `EXPIRED` **only after the password was correct**.
- `userId` must be stable and unique in your system and must not change. It becomes part of the token subject.
- `roles` are plain strings (for example `USER`, `ADMIN`). They end up in the token.
- Any answer that is not HTTP 200 with one of these statuses is treated as "directory unavailable". Users then see "temporarily unavailable" and the failure is **not** counted as a wrong password. So never answer 401 or 500 for a wrong password.
- Never log the password.

### 7.2 Look up a user

`POST {statusUrl}`

```json
{ "userId": "1001" }
```

Answer `200` with the same shape as a successful verify (`status` `SUCCESS` and the current `displayName`, `roles`, `active`; or `DISABLED`, `LOCKED`), or **`404`** if the user no longer exists. It is called on every refresh. It must be fast (a primary key lookup) and must not depend on the password.

### 7.3 Example (Spring Boot)

```java
@RestController
@RequestMapping("/auth")
class AuthServerVerifyController {

    private final UserService users;       // your existing service
    private final String sharedKey;

    AuthServerVerifyController(UserService users, @Value("${authserver.verify-key}") String sharedKey) {
        this.users = users;
        this.sharedKey = sharedKey;
    }

    record VerifyRequest(String username, String password, String clientId, String ipAddress) {}
    record StatusRequest(String userId) {}
    record Answer(String status, String userId, String displayName, List<String> roles, boolean active) {
        static Answer of(String status) { return new Answer(status, null, null, List.of(), false); }
    }

    @PostMapping("/verify")
    ResponseEntity<Answer> verify(@RequestHeader("X-Auth-Server-Key") String key, @RequestBody VerifyRequest req) {
        if (!constantTimeEquals(key, sharedKey)) return ResponseEntity.status(401).build();
        LoginResult r = users.checkLogin(req.username(), req.password(), req.ipAddress());   // your rules
        return ResponseEntity.ok(switch (r.outcome()) {
            case OK -> new Answer("SUCCESS", r.userId(), r.displayName(), r.roles(), true);
            case LOCKED -> Answer.of("LOCKED");
            case DISABLED -> Answer.of("DISABLED");
            case EXPIRED -> Answer.of("EXPIRED");
            default -> Answer.of("INVALID_CREDENTIALS");
        });
    }

    @PostMapping("/status")
    ResponseEntity<Answer> status(@RequestHeader("X-Auth-Server-Key") String key, @RequestBody StatusRequest req) {
        if (!constantTimeEquals(key, sharedKey)) return ResponseEntity.status(401).build();
        return users.findById(req.userId())
            .map(u -> ResponseEntity.ok(new Answer(u.active() ? "SUCCESS" : "DISABLED",
                                                   u.id(), u.displayName(), u.roles(), u.active())))
            .orElseGet(() -> ResponseEntity.notFound().build());
    }

    private static boolean constantTimeEquals(String a, String b) {
        return MessageDigest.isEqual(a.getBytes(StandardCharsets.UTF_8), b.getBytes(StandardCharsets.UTF_8));
    }
}
```

The class names `UserService`, `LoginResult` are placeholders for your own code.

### 7.4 JDBC option (only if you cannot expose a service)

The Auth Server reads your database with a **read-only database user**. Register `"type": "JDBC"` with `jdbcUrl`, `jdbcUsername`, `jdbcSecretRef` (the password is looked up like the shared key, for example `AUTHSERVER_SECRETS_ILOUNGE_DB`), `authQuery`, `loadQuery` and `passwordHashType` (`BCRYPT` or `DELEGATING`):

```sql
-- authQuery (by :username)
SELECT user_id, password_hash, display_name, status, roles FROM app_users WHERE username = :username
-- loadQuery (by :userId)
SELECT user_id, password_hash, display_name, status, roles FROM app_users WHERE user_id = :userId
```

`status` is `ACTIVE` (also `ENABLED` or `OK`), `LOCKED`, `DISABLED` or `EXPIRED`; a missing status counts as disabled. `roles` is a comma-separated string. With JDBC, lockout counting and password expiry rules of your application are **not** applied. Only what the query returns counts. Prefer REMOTE.

## 8. Step 5: Configure your application

### 8.1 P1: Gateway with the central login page

Use the `auth-gateway` project as the template. Settings:

| Setting | Value |
|---|---|
| `AUTH_ISSUER` | The Auth Server's public URL |
| `GATEWAY_CLIENT_ID`, `GATEWAY_CLIENT_SECRET` | From registration (secret from the secret store) |
| Redis | `REDIS_HOST`, `REDIS_PORT`, `REDIS_PASSWORD`, `REDIS_SSL` |
| Route | `/api/<app>/**` to your API with `StripPrefix=1` and `TokenRelay=` |
| Angular | Call `GET /bff/user` at start. On `401` go to `/oauth2/authorization/auth`. Send the `X-XSRF-TOKEN` header on changing calls. Log out with `POST /bff/logout`. |

The registered redirect address must match the gateway's callback exactly: `{gateway base URL}/login/oauth2/code/auth`.

### 8.2 P2: Your own login screen

Your backend calls the token endpoint:

```bash
# Login
curl -s -u ilounge:<secret> -d grant_type=app_login -d username=alice -d password=alice-pass -d scope=app \
  https://auth.example.com/oauth2/token
# Refresh (rotating: always keep the NEW refresh token)
curl -s -u ilounge:<secret> -d grant_type=refresh_token -d refresh_token=<current> \
  https://auth.example.com/oauth2/token
# Logout
curl -s -u ilounge:<secret> -d token=<refresh token> https://auth.example.com/oauth2/revoke
```

Your backend rules:

- Keep the tokens **on the server**, and give the browser only your own session cookie.
- Store the **new** refresh token after every refresh, and never refresh the same token from two requests at once (the second is a reuse).
- Map the errors in the [Functional flows, section 14](01-functional-flows.md#14-what-an-application-sees-when-something-goes-wrong) to your screens. `429` and `503` carry `Retry-After`.
- Call `POST /admin/sessions/revoke` (scope `auth.revoke`) after a password change or when an account is disabled.

### 8.3 P3: Service calls

```bash
curl -s -u orders-batch:<secret> -d grant_type=client_credentials -d scope=orders.read \
  https://auth.example.com/oauth2/token
```

Cache the token until shortly before `expires_in`, then request a new one.

### 8.4 P4: Hand-off

Source backend:

```bash
curl -s -u app1:<secret> -H "Content-Type: application/json" \
  -d '{"targetClientId":"app2","subjectToken":"<user access token>","context":"ENC(...)"}' \
  https://auth.example.com/oauth2/handoff
# {"code":"...","expires_in":60}
```

Redirect the browser to the target gateway's page with `?handoff=<code>`. The target gateway (with `HANDOFF_ENABLED=true` and `HANDOFF_SCOPE=<scope>`) does the rest. The target UI then calls `POST /me/context` once to read the context. Encrypt anything sensitive in `context`, because the browser carries only the code but the context also passes through the target's server.

## 9. Step 6: Protect your API

Add the `auth-introspection-client` library and configure:

```yaml
auth:
  client:
    introspection-uri: https://auth.example.com/oauth2/introspect
    client-id: ilounge-api
    client-secret: ${ILOUNGE_API_AUTH_SECRET}
    required-audience: ilounge-api
    max-cache-ttl: 60s
```

**Java 8 or `javax.servlet` application?** The library above needs Java 21. Use `auth-introspection-client-legacy` instead: same `auth.client.*` settings and the secret from the environment (`AUTH_CLIENT_CLIENT_SECRET`). In a Spring Boot 2.x application you only add the dependency and the properties (the jar registers the filter itself); in a plain WAR or Spring Boot 1.x application you register the filter in `web.xml` or by hand. Its README has the examples. The JVM trust store must contain the CA of the Auth Server's certificate.

In your controllers:

```java
CurrentUser user = CurrentUser.require();
String userId = user.userId();            // your own user id (no application prefix)
boolean admin = user.hasRole("ADMIN");
```

The API must still apply its own rules (is this user allowed to see this record). The token proves who the user is and which roles they have, nothing more.

## 10. Step 7: Test

| Test | Expected |
|---|---|
| Login with a good user | Token returned. `aud` contains your API's audience. |
| Login with a wrong password | `400 invalid_grant`, "Invalid username or password." |
| Login with a locked, disabled, expired user | The matching `account_*` or `password_expired` description |
| Stop your verify service, then log in | `503 temporarily_unavailable` |
| Call the API with the token | `200` |
| Call the API with a token of another application | `401` |
| Log out, wait for the API cache time (60 s), call again | `401` |
| Refresh twice with the same refresh token, more than 10 s apart | The second is refused and the session is revoked |
| Disable the user in your system, then refresh | Refused |
| Five wrong passwords for one user | `429 too_many_attempts` |

The repository contains a Postman collection with these calls (folders "Platform admin", "App backend" and "API: validate a token").

## 11. Step 8: Go-live checklist

- [ ] Verify URLs use `https`, reachable from every Auth Server node, answer within 5 seconds
- [ ] Shared key set on every Auth Server node and in the verify service, from the secret store
- [ ] Client secret and API introspection secret stored only in the secret store
- [ ] Redirect addresses are the production addresses, exact match, no wildcards
- [ ] Audience of the application equals the audience of the API
- [ ] Verify service never returns 401 or 500 for a wrong password, and never logs passwords
- [ ] Password change and account disable call `POST /admin/sessions/revoke`
- [ ] Gateway or backend keeps the **new** refresh token after each refresh
- [ ] Logout calls the revoke endpoint
- [ ] The API applies its own record-level checks
- [ ] Alerts exist for `503` on the token endpoint and `REFRESH_REUSE` events
- [ ] The admin changes (registration, hand-off links) are recorded in your change log

## 12. Changing or removing an application later

The admin API cannot edit or delete an application. Ask the platform team to change the rows listed in [Admin API, section 9](03-admin-api.md#9-not-available-through-the-api). Rotating the secret and switching the directory on or off are available as calls.

## 13. Troubleshooting

| Symptom | Likely cause |
|---|---|
| `invalid_client` (401) | Wrong client id or secret, or the secret was rotated |
| `unauthorized_client` | The client does not hold that grant. Check `grants` at registration. |
| `invalid_scope` | A requested scope was not registered for the client |
| `invalid_request` on `app_login` | Password in the URL, repeated or unknown parameter, or a field too long |
| Login always "Invalid username or password" | The verify service answered `INVALID_CREDENTIALS`. Check its logs and the shared key. |
| Login always "temporarily unavailable" | The verify service is unreachable, answered non-200, URL is not https, or `AUTHSERVER_SECRETS_...` is missing. See the Auth Server log for `directory`. |
| API answers 401 for a good token | Audience mismatch, API disabled, wrong API credentials, or the token expired |
| Central login redirect fails with `redirect_uri` error | The redirect address does not match the registration exactly |
| After a hand-off the target page returns 403 | The code expired (60 s), was already used, or the link is not agreed on both sides |
| Refresh gives `invalid_grant` straight after success | The old refresh token was used again. Store the new one. |
