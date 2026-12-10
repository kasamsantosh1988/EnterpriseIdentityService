# 8. eKYC authentication: registrations and API calls (partners, eApps, hand-off by the eKYC API)

Scope: the authentication layer is added to **eKYC only**. eApps keeps its own login and has no BFF. Partners call the eKYC APIs with `client_credentials`. When a search finds no data, **the eKYC API itself asks the Auth Server for a hand-off code** and returns a link to the eKYC UI. This document replaces the eApps-BFF parts of [eApps and eKYC registration](07-eapps-ekyc-registration.md) for that scope.

> **Status.** The Auth Server change this design needs (hand-off on behalf of a client, migration `V7__handoff_on_behalf.sql`) is written but has **not been compiled or run** yet. Build it, run its tests and review it for security before production. Everything marked *new* below does not exist in earlier builds.

Hosts, secrets and ids are examples. Each secret is shown once at registration: put it in the secret store at once.

## 1. The picture

| Part | What it does |
|---|---|
| Partner backend, eApps BE | Call the eKYC API with a **service token** (`client_credentials`). Never call the Auth Server's hand-off endpoint. |
| eKYC API | Protected by `auth-introspection-client`. On "not found" it asks the Auth Server for a hand-off code, using its own client `ekyc-svc`, and presents the **caller's token** as proof. Returns data or a link. |
| Auth Server | Checks the caller's token, the agreed link and the roles; issues a 60-second single-use code. |
| ekyc_bff (auth-gateway) | The browser arrives with `?handoff=<code>`; the BFF redeems it, keeps the token in its session, sets the cookie and serves the eKYC UI. |
| eKYC UI | Talks only to `ekyc_bff`. Never registered. |

The eApps UI, the eKYC UI and the partners' UIs are not registered. eApps needs no `eapps` login client, no `eapps-api` and no change to its login: `eapps-svc` is both its way into the eKYC API and its hand-off source.

## 2. What is new in the Auth Server

Until now `POST /oauth2/handoff` accepted only a **user's** access token from the **source application**. Two new client settings add a second form:

| Setting (on `POST /admin/apps`) | On which client | Meaning |
|---|---|---|
| `handoffIssuerFor: ["ekyc"]` *(new)* | the eKYC API's client `ekyc-svc` | May request hand-off codes **to these targets** on behalf of other clients. A client is either an issuer or a source, never both. |
| `handoffRoles: ["PARTNER_AGENT"]` *(new)* | each source (a partner, `eapps-svc`) | The roles the people it hands off may get. A request can use these or a subset. |
| `handoffTargets` / `acceptsHandoffFrom` | source / target | Unchanged: both sides must agree. |

How the Auth Server decides, for a request from an issuer:

1. The caller is an issuer for this target.
2. `subjectToken` is an **active `client_credentials` token of another client** (the source). The issuer's own token, or any user token, is refused.
3. The source lists the target (`handoffTargets`) and the target accepts the source (`acceptsHandoffFrom` plus the `handoff` grant).
4. `roles` is empty (all the source's `handoffRoles`) or a subset of them.
5. At most `authserver.handoff.max-issues-per-minute` (default 60) codes per source per minute, counted in the database for all nodes.
6. The person is always `<source clientId>:<userRef>` (`userRef` is optional, default `service`, no `:` or spaces). Example: `partner-acme:agent-77`.

The token the eKYC BFF receives has `sub = partner-acme:agent-77`, `src = partner-acme`, the roles above, `aud = ekyc-api`, **`asserted = true`**, 30 minutes, no refresh token. *Asserted* means the source named the person; the Auth Server did not authenticate them. A request from a source application with a user token (the older form) is unchanged.

## 3. Registration order

1. Get the admin token (5.1).
2. Register `ekyc-api`, then `ekyc`, `ekyc-svc`, `eapps-svc`, and one client per partner.
3. Store every secret the moment it is shown.

## 4. Registration payloads

### 4.1 The eKYC API (`POST /admin/resource-servers`)

```json
{ "id": "ekyc-api", "audience": "ekyc-api", "name": "eKYC API" }
```

The response gives the API's introspection client id and secret (section 7).

### 4.2 `ekyc` (the BFF), `POST /admin/apps`

```json
{
  "clientId": "ekyc",
  "name": "eKYC",
  "grants": ["handoff"],
  "scopes": ["ekyc.app"],
  "audiences": ["ekyc-api"],
  "acceptsHandoffFrom": ["eapps-svc", "partner-acme"]
}
```

Add every new partner to `acceptsHandoffFrom` (use `POST /admin/apps/ekyc/handoff-links` to change the list later).

If eKYC users also sign in directly, add `authorization_code`, `refresh_token`, `client_credentials` to `grants`, `redirectUris`, `openid` and `auth.revoke` to scopes, and a `directory` (see doc 07, section 4.3).

### 4.3 `ekyc-svc` (the eKYC API asks for codes)

```json
{
  "clientId": "ekyc-svc",
  "name": "eKYC API hand-off issuer",
  "grants": ["client_credentials"],
  "handoffIssuerFor": ["ekyc"]
}
```

It has no scopes and no audience: it is only used to call `/oauth2/handoff`. Keep its secret on the eKYC API servers only. Do not reuse the API's introspection client for this.

### 4.4 `eapps-svc` (eApps backend: service calls and hand-off source)

```json
{
  "clientId": "eapps-svc",
  "name": "eApps backend",
  "grants": ["client_credentials"],
  "scopes": ["ekyc.internal", "auth.revoke"],
  "audiences": ["ekyc-api"],
  "handoffTargets": ["ekyc"],
  "handoffRoles": ["AGENT", "SUPERVISOR"]
}
```

eApps users arrive in eKYC as `eapps-svc:<userRef>` with the roles the eApps BE asks for (a subset of `handoffRoles`). `auth.revoke` lets the eApps BE sign a user out of eKYC (5.8).

### 4.5 A partner (one per partner)

```json
{
  "clientId": "partner-acme",
  "name": "Acme (partner)",
  "grants": ["client_credentials"],
  "scopes": ["ekyc.partner", "auth.revoke"],
  "audiences": ["ekyc-api"],
  "handoffTargets": ["ekyc"],
  "handoffRoles": ["PARTNER_AGENT"]
}
```

Drop `auth.revoke` if the partner does not need to end its own users' eKYC sessions. The partner's tokens work only against the eKYC API (`aud = ekyc-api`).

### 4.6 Link summary

| Setting | Meaning |
|---|---|
| `partner-acme` / `eapps-svc` → `handoffTargets: ["ekyc"]` | The source may send people to eKYC |
| `ekyc` → `acceptsHandoffFrom` lists them, with the `handoff` grant | eKYC agrees. Both sides must agree. |
| `*` → `handoffRoles` | The most the source may give its people |
| `ekyc-svc` → `handoffIssuerFor: ["ekyc"]` | Only the eKYC API's client may ask on behalf of others |
| `ekyc` → scope `ekyc.app`, audience `ekyc-api` | The hand-off token's scope; the eKYC API accepts it |

## 5. API calls and payloads

### 5.1 Admin token and registration

```bash
ADMIN=$(curl -s -u platform-admin:<admin-secret> -d grant_type=client_credentials -d scope=auth.admin \
  https://auth.example.com/oauth2/token | jq -r .access_token)

curl -s -X POST https://auth.example.com/admin/resource-servers \
  -H "Authorization: Bearer $ADMIN" -H "Content-Type: application/json" \
  -d '{ "id": "ekyc-api", "audience": "ekyc-api", "name": "eKYC API" }'

curl -s -X POST https://auth.example.com/admin/apps \
  -H "Authorization: Bearer $ADMIN" -H "Content-Type: application/json" -d @ekyc.json
```

Repeat the last call for `ekyc-svc.json`, `eapps-svc.json` and each partner. `/admin` is reachable only from the admin network.

### 5.2 The partner (or eApps BE): service token, then search

```bash
curl -s -u partner-acme:<secret> -d grant_type=client_credentials -d scope=ekyc.partner \
  https://auth.example.com/oauth2/token
```

```http
POST https://ekyc-api.example.com/ekyc/search
Authorization: Bearer <the partner's service token>
Content-Type: application/json

{
  "pan": "ABCDE1234F",
  "handoff": { "userRef": "agent-77", "roles": ["PARTNER_AGENT"] }
}
```

`handoff` is optional and only used when nothing is found. This request shape is a suggestion: agree it with the eKYC API owners. The landing page and the context are chosen by the **eKYC API**, not by the caller, so a partner cannot send a user to an arbitrary page.

Answers:

```json
{ "found": true,  "data": { "...": "..." } }
{ "found": false, "handoffUrl": "https://ekyc.example.com/kyc/new?handoff=q8vV...Zk", "expiresIn": 60 }
```

`/kyc/new` is a page of the eKYC UI, not an API.

### 5.3 The eKYC API asks for the code

Only when nothing is found and the caller sent `handoff`. The eKYC API reads the caller's token from the `Authorization` header of the incoming request (the library gives the parsed caller, not the raw token):

```http
POST https://auth.example.com/oauth2/handoff
Authorization: Basic base64(ekyc-svc:<ekyc-svc secret>)
Content-Type: application/json

{
  "targetClientId": "ekyc",
  "subjectToken": "<the caller's access token, the Bearer on the incoming search call>",
  "userRef": "agent-77",
  "roles": ["PARTNER_AGENT"],
  "context": "<encrypted search criteria, printable text up to 2048 chars>"
}
```

```json
{ "code": "q8vV...Zk", "expires_in": 60 }
```

Sketch of the eKYC API side (Spring Boot 4, not compiled here):

```java
String bearer = request.getHeader("Authorization").substring("Bearer ".length()).trim();
Map<?,?> answer = authServer.post().uri("/oauth2/handoff")
    .headers(h -> h.setBasicAuth("ekyc-svc", secret, StandardCharsets.UTF_8))
    .body(Map.of("targetClientId", "ekyc", "subjectToken", bearer,
                 "userRef", userRef, "roles", roles, "context", encryptedContext))
    .retrieve().body(Map.class);
String url = uiBaseUrl + "/kyc/new?handoff=" + answer.get("code");
```

The code lives **60 seconds** and works **once**. Errors come as `{"error": "...", "error_description": "..."}`:

| Status | `error` | Cause |
|---|---|---|
| 400 | `invalid_request` | Missing `subjectToken`, bad `targetClientId`, bad `userRef` (a `:` or spaces), too many or badly named roles, context too long or not printable |
| 401 | `invalid_client` | Wrong `ekyc-svc` credentials |
| 401 | `invalid_token` | The caller's token is unknown, expired or revoked |
| 403 | `access_denied` | The caller is not an issuer for the target; the token is not another client's service token; the link is missing; the target lacks the `handoff` grant; a role is outside `handoffRoles` |
| 429 | `too_many_requests` | Rate limit for that source reached |

### 5.4 The caller sends the browser to the link

The partner's backend returns `handoffUrl` to its own UI (or redirects), which opens it as a full page navigation (`window.location.href`). The link is a one-time credential for 60 seconds: do not store, log or email it.

### 5.5 `ekyc_bff` redeems the code (automatic)

On `GET /kyc/new?handoff=<code>` (the BFF has `HANDOFF_ENABLED=true`, `HANDOFF_SCOPE=ekyc.app`):

```http
POST https://auth.example.com/oauth2/token
Authorization: Basic base64(ekyc:<ekyc secret>)
Content-Type: application/x-www-form-urlencoded

grant_type=handoff&code=q8vV...Zk&scope=ekyc.app
```

```json
{
  "access_token": "<opaque>", "token_type": "Bearer", "expires_in": 1800, "scope": "ekyc.app",
  "sub": "partner-acme:agent-77", "roles": "PARTNER_AGENT", "src": "partner-acme",
  "asserted": true, "context": "<the context>"
}
```

The BFF keeps the token in its Redis session and answers `302` to `/kyc/new` (code removed) with `Set-Cookie: GWSESSION=...; HttpOnly; Secure; SameSite=Lax`. A bad, used or expired code gets a plain `403`.

### 5.6 The eKYC UI

`POST https://ekyc.example.com/me/context` (cookie and CSRF header) returns `{ "context": "..." }` **once**; later calls get `204`. All other calls go to `/api/ekyc/...` with the cookie; the BFF adds the bearer token.

### 5.7 What the eKYC API sees

| Caller | `isService()` | `directory()` | `subject` | Roles |
|---|---|---|---|---|
| Partner or eApps BE, direct API call | true | none | `partner-acme` | none (use scopes) |
| Person after hand-off | false | `partner-acme` (the source) | `partner-acme:agent-77` | `PARTNER_AGENT` |
| Person who signed in at eKYC (if enabled) | false | `ekyc` | `ekyc:2001` | from the eKYC directory |

**Filter by `directory()`.** A partner's people must see only that partner's records: check it on every record access, not only at the door. The `asserted` claim marks identities named by a source; the eKYC API can treat them with less trust (for example, no approval rights).

### 5.8 Ending a session

The source ends its people's eKYC sessions with its own client (`auth.revoke`):

```bash
TOKEN=$(curl -s -u partner-acme:<secret> -d grant_type=client_credentials -d scope=auth.revoke \
  https://auth.example.com/oauth2/token | jq -r .access_token)
curl -s -X POST https://auth.example.com/admin/sessions/revoke \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" -d '{ "userId": "agent-77" }'
```

A revoke of `partner-acme:agent-77` also ends the hand-off token held by eKYC, because the principal is the same.

## 6. ekyc_bff settings

| Setting | Value |
|---|---|
| `GATEWAY_CLIENT_ID` / `GATEWAY_CLIENT_SECRET` | `ekyc` / its secret |
| `AUTH_ISSUER` | the Auth Server's issuer URL (must be reachable when the BFF starts) |
| `HANDOFF_ENABLED` / `HANDOFF_SCOPE` | `true` / `ekyc.app` |
| `scope` (only if eKYC users also sign in directly) | `openid,ekyc.app` (the default `openid,app` gives `invalid_scope`) |
| Redis | `REDIS_HOST`, `REDIS_PORT`, `REDIS_PASSWORD`, `REDIS_SSL` |

Routes (first match wins). The BFF must also serve the UI, because after the redeem it redirects to the **same path on the same host**:

```yaml
routes:
  - id: ekyc-api
    uri: ${EKYC_API_URL}
    predicates: [ Path=/api/ekyc/** ]
    filters: [ StripPrefix=1, TokenRelay= ]
  - id: ekyc-ui
    uri: ${EKYC_UI_URL}        # where the Angular files are served
    predicates: [ Path=/** ]
```

The `ekyc-ui` route is **not in the gateway yet**: add and test it. The BFF's public host is the address the eKYC API puts into `handoffUrl` (setting `ekyc.ui.base-url`).

## 7. The eKYC API side

Add `auth-introspection-client` (Java 21, Spring Boot 4) or `auth-introspection-client-legacy` (Java 8, Spring Boot 2.x). The properties are mandatory:

```yaml
auth:
  client:
    introspection-uri: https://auth.example.com/oauth2/introspect
    client-id: <introspection client id from 4.1>
    client-secret: ${EKYC_API_SECRET}
    required-audience: ekyc-api
```

Plus the eKYC API's own settings for the hand-off: the `ekyc-svc` secret (secret store), the Auth Server URL, `ekyc.ui.base-url`, and the landing path.

## 8. Rules and limits to remember

- A leaked **partner** secret lets the holder get tokens for that partner and, through the eKYC API, links for people of that partner with the roles in `handoffRoles`. Nothing more. A leaked **`ekyc-svc`** secret alone cannot create a session: it also needs a valid token of a linked source.
- Keep `handoffRoles` small. Partner roles must not include anything that approves or administers.
- The link works for 60 seconds, once. A partner cannot email it or show it later: it must open the eKYC UI at once. For a "later" link, the partner calls the search API again.
- The session is 30 minutes with no refresh. After that the partner repeats the search.
- `userRef` comes from the partner and is not verified by eKYC. It identifies the person for audit only.
- Network: `/oauth2/handoff` is reachable from the eKYC API servers only (not from partners, not from the internet). `/admin` stays on the admin network.
- Each code issued on behalf is audited as `HANDOFF_ISSUED_ON_BEHALF` (issuer, source, person); alert on `HANDOFF_DENIED` bursts.

## 9. Checks before go-live

1. The eKYC API answers `401` without a token and `200` with a partner token for `/ekyc/search`.
2. A search with no data and a `handoff` block returns a `handoffUrl`; without the block it returns the plain "not found".
3. Opening the URL once signs the person in (cookie set, code gone from the address bar). Opening it again gives `403`.
4. `/api/ekyc/...` works with the cookie. The eKYC API sees `directory() = partner-acme` and `asserted`.
5. A role outside `handoffRoles` gets `403`; a missing link gets `403`; the 61st code in a minute gets `429`.
6. After the sign-out call, the next API call answers `401` within 60 seconds.
7. `/oauth2/handoff` is unreachable from a partner network.
