# eApps and eKYC: Registration Payloads and Explanation

> The current scope has **no eApps BFF** (authentication is added to eKYC only). See [8. eKYC authentication](08-ekyc-authentication-registration.md). This document still applies if eApps gets a BFF later.

**Audience:** platform admin, eApps and eKYC developers.
**Related pages:** [Grants and scopes](06-grants-and-scopes.md) · [Onboarding guide](04-onboarding-guide.md) · [Admin API](03-admin-api.md) · [Functional flows](01-functional-flows.md)

This page registers the target landscape: **eApps** (UI, BFF, backend `eappspolicyservice`) and **eKYC** (UI, BFF, API), with users moving from eApps to eKYC by hand-off, eApps calling eKYC as a service, and other internal services calling both. All hostnames, secrets and verify URLs are examples.

---

## 1. The landscape and the scenarios

```mermaid
flowchart LR
    U[User] --> EUI[eApps UI]
    U --> KUI[eKYC UI]
    EUI --> EBFF[eapps_bff\nclient: eapps]
    KUI --> KBFF[ekyc_bff\nclient: ekyc]
    EBFF -- Bearer --> EAPI[eapps API\neappspolicyservice]
    KBFF -- Bearer --> KAPI[ekyc API]
    EAPI -- service token\nclient: eapps-svc --> KAPI
    SVC[Other internal services] -- service token\none client each --> EAPI
    SVC -- service token --> KAPI
    EAPI -. requests hand-off code .-> AS[Auth Server]
    KBFF -. redeems code .-> AS
    EAPI -. introspect .-> AS
    KAPI -. introspect .-> AS
```

| # | Scenario | Mechanism |
|---|---|---|
| S1 | eApps user signs in | **Central login page**, through `eapps_bff` (client `eapps`) |
| S2 | eApps user searches eKYC details; no data found, so the user is sent to eKYC without signing in again | The eKYC search API answers "not found, hand off". The **eApps backend** requests the **hand-off** code (client `eapps`). `ekyc_bff` redeems it. |
| S3 | eKYC user signs in directly | **Central login page**, through `ekyc_bff` (client `ekyc`) |
| S4 | eApps backend calls the eKYC API (no user) | **Service token** (`client_credentials`), client `eapps-svc` |
| S5 | Other internal services call the eApps or eKYC API | **Service token**, one client per calling service |
| S6 | eApps ends a user's sessions after a password change | **Revoke-all** call with client `eapps` |

## 2. What is registered

### 2.1 Two APIs (resource servers)

| Id | Audience | Who uses the introspection credentials |
|---|---|---|
| `eapps-api` | `eapps-api` | eApps backend (`eappspolicyservice`) |
| `ekyc-api` | `ekyc-api` | eKYC API |

### 2.2 Clients

| Client id | Used by | Grants | Scopes | Audience of its tokens | Directory | Hand-off |
|---|---|---|---|---|---|---|
| `eapps` | `eapps_bff`, and the eApps backend (hand-off requests and revoke) | `authorization_code`, `refresh_token`, `client_credentials` | `openid`, `eapps.app`, `auth.revoke` | `eapps-api` | eApps verify service | targets: `ekyc` |
| `ekyc` | `ekyc_bff` (and the eKYC backend for revoke) | `authorization_code`, `refresh_token`, `client_credentials`, `handoff` | `openid`, `ekyc.app`, `auth.revoke` | `ekyc-api` | eKYC verify service | accepts from: `eapps` |
| `eapps-svc` | eApps backend calling eKYC | `client_credentials` | `ekyc.internal` | `ekyc-api` | none | none |
| `<service>-svc` | each other internal service | `client_credentials` | `eapps.internal` or `ekyc.internal` | `eapps-api` or `ekyc-api` | none | none |

Naming decisions behind this table (please confirm):

- **The client id is the user namespace.** A user's token subject is `<client id>:<user id>`. So the client ids for the two applications are `eapps` and `ekyc`, not `eapps-bff`. A BFF is not a separate application: it is the program that holds the application's client credentials.
- **One client per calling service for internal calls**, never one shared secret for all services. Each call is then audited under its own name and can be disabled or rotated alone.
- **The audience is the API that should accept the token.** `eapps-svc` tokens carry `ekyc-api` only, so they are useless against the eApps API.

## 3. Registration order

Order does not matter between the two applications for hand-off links (the other side does not have to exist yet). Recommended order:

1. Get the admin token.
2. Register the two APIs. Store the introspection secrets.
3. Put the verify shared keys on every Auth Server node (`AUTHSERVER_SECRETS_EAPPS_VERIFY`, `AUTHSERVER_SECRETS_EKYC_VERIFY`).
4. Register `eapps`, then `ekyc` (hand-off links are included in the payloads).
5. Register `eapps-svc` and the other service clients.
6. Store every secret in the secret store the moment it is shown. **Each secret is shown once.**

```bash
ADMIN=$(curl -s -u platform-admin:<admin-secret> -d grant_type=client_credentials -d scope=auth.admin \
  https://auth.example.com/oauth2/token | jq -r .access_token)
```

## 4. Payloads

### 4.1 APIs

```bash
curl -s -X POST https://auth.example.com/admin/resource-servers \
  -H "Authorization: Bearer $ADMIN" -H "Content-Type: application/json" \
  -d '{ "id": "eapps-api", "audience": "eapps-api", "name": "eApps policy service" }'

curl -s -X POST https://auth.example.com/admin/resource-servers \
  -H "Authorization: Bearer $ADMIN" -H "Content-Type: application/json" \
  -d '{ "id": "ekyc-api", "audience": "ekyc-api", "name": "eKYC API" }'
```

### 4.2 `eapps` (eapps_bff, central login, can hand off to eKYC)

```json
{
  "clientId": "eapps",
  "name": "eApps",
  "grants": ["authorization_code", "refresh_token", "client_credentials"],
  "redirectUris": ["https://eapps.example.com/login/oauth2/code/auth"],
  "scopes": ["openid", "eapps.app", "auth.revoke"],
  "audiences": ["eapps-api"],
  "directory": {
    "type": "REMOTE",
    "verifyUrl": "https://eapps-internal.example.com/auth/verify",
    "statusUrl": "https://eapps-internal.example.com/auth/status",
    "verifySecretRef": "eapps-verify"
  },
  "handoffTargets": ["ekyc"]
}
```

### 4.3 `ekyc` (ekyc_bff, central login, accepts hand-off from eApps)

```json
{
  "clientId": "ekyc",
  "name": "eKYC",
  "grants": ["authorization_code", "refresh_token", "client_credentials", "handoff"],
  "redirectUris": ["https://ekyc.example.com/login/oauth2/code/auth"],
  "scopes": ["openid", "ekyc.app", "auth.revoke"],
  "audiences": ["ekyc-api"],
  "directory": {
    "type": "REMOTE",
    "verifyUrl": "https://ekyc-internal.example.com/auth/verify",
    "statusUrl": "https://ekyc-internal.example.com/auth/status",
    "verifySecretRef": "ekyc-verify"
  },
  "acceptsHandoffFrom": ["eapps"]
}
```

**Variant:** if eKYC is **only** reached by hand-off and has no users of its own, use `"grants": ["handoff"]`, `"scopes": ["ekyc.app"]`, `"audiences": ["ekyc-api"]`, `"acceptsHandoffFrom": ["eapps"]` and **no** redirect URIs, directory, `openid` or `auth.revoke`. That is the smaller and safer registration. Choose it if the eKYC users are all eApps users.

### 4.4 `eapps-svc` (eApps backend calls the eKYC API)

```json
{
  "clientId": "eapps-svc",
  "name": "eApps backend to eKYC",
  "grants": ["client_credentials"],
  "scopes": ["ekyc.internal"],
  "audiences": ["ekyc-api"]
}
```

### 4.5 Other internal services (template and examples)

```json
{ "clientId": "claims-svc", "name": "Claims service to eApps",
  "grants": ["client_credentials"], "scopes": ["eapps.internal"], "audiences": ["eapps-api"] }
```

```json
{ "clientId": "reports-batch", "name": "Reports batch to eApps and eKYC",
  "grants": ["client_credentials"], "scopes": ["eapps.internal", "ekyc.internal"],
  "audiences": ["eapps-api", "ekyc-api"] }
```

The second shows a caller that needs both APIs: its token carries both audiences, so each API sees it as valid. Use this only when one caller really needs both. Otherwise register two clients.

## 5. How each scenario works with these values

### S1 and S3: signing in through a BFF

1. The browser opens the UI; the BFF has no session and sends the browser to the Auth Server's login page for its client (`eapps` or `ekyc`).
2. The user types the password; the Auth Server asks that application's verify service (`eapps-verify` or `ekyc-verify` shared key).
3. The BFF exchanges the code and stores the tokens server side. The token's subject is `eapps:1001` or `ekyc:2001`, its roles are the roles that application's directory returned, and its audience is the application's API.
4. Every API call goes through the BFF, which adds the token. The API validates it with the Auth Server (its own `eapps-api` or `ekyc-api` credentials).

A browser signed in for `eapps` that opens the `ekyc` sign-in directly is asked to sign in again: a login belongs to **one** client. That is why S2 uses hand-off.

### S2: eApps searches eKYC details, and hands the user off when there is no data

The user is signed in at eApps. The UI calls the eApps backend `searchEkycDetails`. The eApps backend calls the eKYC search API as `eapps-svc`. If eKYC has the data, it is returned. If not, the user is handed off to eKYC.

```mermaid
sequenceDiagram
    autonumber
    actor U as User (signed in at eApps)
    participant EUI as eApps UI
    participant EB as eapps_bff
    participant EAPI as eApps backend
    participant AS as Auth Server
    participant KAPI as ekyc search API
    participant KB as ekyc_bff
    U->>EUI: Search eKYC details
    EUI->>EB: searchEkycDetails (session cookie)
    EB->>EAPI: Bearer: user token (eapps)
    EAPI->>AS: Service token, client eapps-svc (cached)
    AS-->>EAPI: Service token (aud ekyc-api)
    EAPI->>KAPI: Search, Bearer: service token
    alt Data exists
        KAPI-->>EAPI: The data
        EAPI-->>EUI: The data
    else No data
        KAPI-->>EAPI: found=false, handoff needed, landing path and context
        EAPI->>AS: POST /oauth2/handoff (client eapps, the user's token, target ekyc, context)
        AS-->>EAPI: One-time code (60 s)
        EAPI-->>EUI: redirectUrl = https://ekyc.example.com/<path>?handoff=code
        EUI->>KB: Browser goes to the redirect URL
        KB->>AS: Redeem code, grant handoff (client ekyc)
        AS-->>KB: Access token (sub eapps:1001, src eapps, aud ekyc-api, 30 min) and context
        KB-->>EUI: Redirect without the code, session cookie
        EUI->>KB: POST /me/context (once)
    end
```

Who does what:

| Step | Component | Detail |
|---|---|---|
| Search with no user | eApps backend, client `eapps-svc` | Service call as in S4. The eKYC API sees a service token (scope `ekyc.internal`), no user. |
| "Not found" answer | **eKYC search API** | Returns for example `{ "found": false, "handoff": { "path": "/kyc/new", "context": "ENC(...)" } }`. It decides **whether** a hand-off is needed and **what context** to carry (what the eKYC screen should prefill). It does **not** talk to the Auth Server for the code. |
| Request the code | **eApps backend** | Calls `POST /oauth2/handoff` with the **`eapps` client credentials** (Basic), the **user's access token** (the one the eapps_bff relayed on this request) as `subjectToken`, `targetClientId: "ekyc"` and the `context`. Builds the URL from its own setting for the eKYC address, the `path` from the eKYC answer and `?handoff=<code>`. |
| Redirect | eApps backend, then eApps UI | The eApps backend returns the redirect URL instead of data (for example `{ "redirectUrl": "..." }`). The UI checks: data or `redirectUrl`, and navigates to the URL. |
| Redeem the code | **`ekyc_bff`** | Receives `?handoff=<code>`, redeems it with the `ekyc` client, starts a session, reads the context once for the eKYC UI. |

Why the eKYC API cannot request the code:

| Rule in the Auth Server | Effect |
|---|---|
| The caller of `/oauth2/handoff` must be the **source client** (`eapps`) | The eKYC API would need the `eapps` secret. It should never have it. |
| The subject token must be a **user's** token issued to the caller | The eKYC API only has the `eapps-svc` service token. A service token is refused ("not a user token"), as is a token of another client. |
| Service-initiated hand-off without a user token | Not built |

What the registration does for this:

| Value | Role |
|---|---|
| `eapps` → `handoffTargets: ["ekyc"]` | eApps may send users to eKYC |
| `ekyc` → `acceptsHandoffFrom: ["eapps"]` and the `handoff` grant | eKYC agrees. Both sides must agree. |
| `ekyc` → scope `ekyc.app` | The scope of the hand-off token (`HANDOFF_SCOPE=ekyc.app` on `ekyc_bff`). `openid` cannot be used. |
| `ekyc` → audiences `ekyc-api` | The hand-off token is accepted by the eKYC API |
| `eapps-svc` → `ekyc.internal` | The search call, with no user |

Timing and sizes: the code lives 60 seconds and is used once, so the eApps backend requests it **only when it is needed** (not before the search), and the UI follows the redirect at once. The context is printable text of at most 2048 characters. It passes through the eApps backend and the `ekyc_bff` server, so **encrypt anything sensitive** (the eKYC API encrypts it, `ekyc_bff` hands it to the eKYC UI, and the eKYC API decrypts it).

What the token looks like to the eKYC API after the hand-off: `sub = eapps:1001`, `dir = eapps`, `uid = 1001`, `src = eapps`, `roles` = the **eApps** roles, `aud = ekyc-api`, 30 minutes, no refresh token.

### S4: eApps backend calls the eKYC API

1. `eapps-svc` requests a token: `grant_type=client_credentials`, `scope=ekyc.internal`, authenticated with its client id and secret.
2. The token has no user claims (no `uid`, no `roles`) and `aud = ekyc-api`.
3. The eApps backend caches the token until shortly before the 30 minutes end and sends it as `Authorization: Bearer`.
4. The eKYC API validates it with the Auth Server and sees `isService()` true and scope `ekyc.internal`.

```bash
curl -s -u eapps-svc:<secret> -d grant_type=client_credentials -d scope=ekyc.internal \
  https://auth.example.com/oauth2/token
```

### S5: other internal services

Same as S4 with their own client. Disable one service's access without affecting others by changing its client row (the admin API cannot disable a client; rotate its secret to cut it off at once).

### S6: revoke after a password change

The eApps backend uses the `eapps` client (`client_credentials`, scope `auth.revoke`) to call `POST /admin/sessions/revoke` with the user id. Because the hand-off token's principal is also `eapps:<id>`, this ends the **eKYC session of that user too**. It has to be the `eapps` client, since a revoke only works on users of the client that calls it (see [Grants and scopes, 5.4](06-grants-and-scopes.md#54-the-revoke-rule-that-is-easy-to-get-wrong)).

## 6. Settings on the two BFFs

| Setting | `eapps_bff` | `ekyc_bff` |
|---|---|---|
| `GATEWAY_CLIENT_ID` | `eapps` | `ekyc` |
| `GATEWAY_CLIENT_SECRET` | secret of `eapps` | secret of `ekyc` |
| Registered scopes requested at login (`scope` in the gateway's `application.yml`, default `openid,app`) | `openid,eapps.app` | `openid,ekyc.app` |
| `HANDOFF_ENABLED` | not needed (this is the sending side) | `true` |
| `HANDOFF_SCOPE` | not needed | `ekyc.app` |
| Redirect URI | `https://eapps.example.com/login/oauth2/code/auth` | `https://ekyc.example.com/login/oauth2/code/auth` |
| Route to its API | `/api/eapps/**` to eappspolicyservice | `/api/ekyc/**` to the eKYC API |

The reference gateway asks for `openid,app` by default. Change it to the registered scope, or the sign-in fails with `invalid_scope`.

## 7. Things to decide or build (please read)

| # | Item | Detail |
|---|---|---|
| 1 | **The sending side of hand-off must be built in the eApps backend.** | The reference gateway can **receive** a hand-off (`ekyc_bff`). Nothing yet **sends** one. The eApps backend needs a small client for `POST /oauth2/handoff` (the `eapps` client credentials, the user's token from the incoming request, the context), and the `searchEkycDetails` response must allow `redirectUrl` instead of data. The eApps backend must be able to see the user's token: check that the eapps_bff relays it to this endpoint (it does for routes with the token relay). |
| 2 | **Users in eKYC after hand-off are eApps users.** | The token says `dir=eapps`, `uid=<eApps user id>` and carries **eApps roles**. The eKYC API must decide how it treats them: map the eApps user id to its own record, accept the eApps roles for those requests, and apply its record-level checks. This is the biggest design point. |
| 3 | **Hand-off sessions last 30 minutes and cannot refresh.** | After that the user returns through eApps. Check this is acceptable for the eKYC task length. If not, the longer-lived option is that eKYC users sign in directly. |
| 4 | **No user identity on service calls.** | `eapps-svc` tokens carry no user. If eKYC needs to know which user an eApps call is for, eApps sends it as a business parameter and eKYC trusts the calling service. Passing the user's identity from service to service (token exchange) is not built. |
| 5 | **The eKYC API must tell user tokens from service tokens.** | Internal endpoints should require a service token with scope `ekyc.internal` (`isService()` and `scopes`). User endpoints should refuse service tokens. The library does not enforce either rule by itself. |
| 6 | **Shared client secret.** | The eApps backend needs the `eapps` client secret to request hand-off codes and to call revoke. It is the same secret `eapps_bff` uses. The eKYC API does **not** need any `eapps` secret. Keep secrets only in the secret store. |
| 7 | **Registrations cannot be edited through the API.** | Scopes, grants and redirect addresses are fixed at registration. Plan production and test URLs separately (separate client ids or separate environments) and confirm the names before registering. |
| 8 | **Hand-off has not been run end to end yet.** | Treat S2 as implemented but unproven until story AS-03 is done. |
| 9 | **The eKYC search API needs a clear answer contract.** | Agree the shape with the eApps team: `found`, the data, or `handoff` with `path` and `context`, and the error cases. The eKYC API must not return a redirect address itself, because only the eApps backend knows the eKYC base address and holds the code. |
