# Auth Server: Grants and Scopes (what to register for each application)

**Audience:** platform admins, application developers.
**Related pages:** [Onboarding guide](04-onboarding-guide.md) · [Admin API](03-admin-api.md) · [Functional flows](01-functional-flows.md)

When you register an application (`POST /admin/apps`) you must choose its **grants** and its **scopes**. This page shows the differences first, then ready-to-copy examples for each kind of application, then the details and common mistakes.

---

## 1. The difference in one minute

| Term | Plain meaning | Question it answers | Set at registration in |
|---|---|---|---|
| **Grant** | A **way of getting a token** | *How* is this application allowed to sign users in or get a token? | `grants` |
| **Scope** | A **label on the token** naming what the token is for | *What* may the token be used for? | `scopes` |
| **Audience** | **Which API** accepts the token | *Who* may read the token? | `audiences` |
| **Role** | What the **user** is in the application (`USER`, `ADMIN`) | Who is this user? | **Not registered**: comes from the application's verify service |

An easy picture: the **grant** is the door you use to enter, the **scope** is what is printed on your visitor badge, the **audience** is the building the badge is valid in, and the **role** is your job title.

### The five grants

| Grant value | What the application does | Who uses it | User involved? | Refresh token? |
|---|---|---|---|---|
| `authorization_code` | Sends the browser to the Auth Server's login page; gets a code back and exchanges it for tokens | A **gateway** doing browser sign-in (central login page) | Yes | Only if the client also has `refresh_token` |
| `app_login` | The application's **own login screen** forwards the username and password to the token endpoint | An application **backend** with its own login screen | Yes | Only if the client also has `refresh_token` |
| `refresh_token` | Exchanges a refresh token for a new access token (a new refresh token each time) | Anything that keeps users signed in | Yes (existing session) | It **is** the refresh |
| `client_credentials` | Gets a token with just its client id and secret, no user | A **service**, a partner, a batch job, and any backend that calls the revoke API | **No** | No |
| `handoff` | Redeems a one-time hand-off code for a user vouched for by another application | The **target** application of a hand-off | Yes (vouched for) | No |

Important: `refresh_token` is **not** a login. It does nothing on its own. It only allows a client that already signed users in (through `authorization_code` or `app_login`) to keep their sessions alive and to be given a refresh token in the first place. A user-login client without it has to make the user sign in every 30 minutes.

### Scopes in short

- A scope is a **short text label** such as `app`, `ekyc.api`, `orders.read`, `openid`, `auth.revoke`.
- A client can only ask for scopes that are **registered** for it. Anything else is refused with `invalid_scope`.
- The scopes the token was issued with appear in the token (`scope`) and are given to the API when it validates the token.
- The Auth Server itself only **acts** on the `auth.*` scopes (admin and revoke calls) and on `openid`. For all other scopes the Auth Server only checks and records them. **Whether a scope means anything is decided by the API**, which may check it (`user.scopes()` in the API library). The introspection client does not check scopes by itself.

## 2. Examples first: what to register for each kind of application

Each example is a complete request body for `POST /admin/apps`. Names are examples. Directory values are for illustration.

### Example A: Browser application behind a gateway (central login page)

Used by the **eKYC gateway**. The browser is sent to the Auth Server's login page.

```json
{
  "clientId": "ekyc",
  "name": "eKYC",
  "grants": ["authorization_code", "refresh_token", "client_credentials"],
  "redirectUris": ["https://ekyc.example.com/login/oauth2/code/auth"],
  "scopes": ["openid", "ekyc.app", "auth.revoke"],
  "audiences": ["ekyc-api"],
  "directory": {
    "type": "REMOTE",
    "verifyUrl": "https://ekyc-internal.example.com/auth/verify",
    "statusUrl": "https://ekyc-internal.example.com/auth/status",
    "verifySecretRef": "ekyc-verify"
  }
}
```

| Value | Why |
|---|---|
| `authorization_code` | The gateway does the browser sign-in |
| `refresh_token` | The gateway refreshes the user's token silently every 30 minutes |
| `client_credentials` + scope `auth.revoke` | Lets the eKYC backend call "sign this user out everywhere" after a password change. Remove both if you do not need it. |
| `redirectUris` | Required for `authorization_code`. Must equal the gateway callback exactly. |
| scope `openid` | Needed by the gateway for sign-in (it reads the user's identity from the ID token). Only for this grant. |
| scope `ekyc.app` | A label for tokens of this application (the gateway asks for `openid,ekyc.app` in its settings) |
| `audiences` | The API that accepts these tokens |
| `directory` | Required: the Auth Server must be able to check the users' logins |

### Example B: Application with its own login screen

The user types the password into **the application's screen**. The backend forwards it.

```json
{
  "clientId": "ilounge",
  "name": "iLounge",
  "grants": ["app_login", "refresh_token", "client_credentials"],
  "scopes": ["app", "auth.revoke"],
  "audiences": ["ilounge-api"],
  "directory": { "type": "REMOTE", "verifyUrl": "https://ilounge.example.com/auth/verify",
                 "statusUrl": "https://ilounge.example.com/auth/status", "verifySecretRef": "ilounge-verify" }
}
```

| Value | Why |
|---|---|
| `app_login` | The backend sends username and password to `/oauth2/token` |
| `refresh_token` | Keep the user signed in (without it there is no refresh token) |
| `client_credentials` + `auth.revoke` | Same as example A (optional) |
| No `redirectUris`, no `openid` | Not used: nothing is redirected and `app_login` never issues an ID token. `openid` is **refused** for `app_login`. |

### Example C: Service, partner or batch job (no user)

```json
{
  "clientId": "orders-batch",
  "name": "Orders nightly batch",
  "grants": ["client_credentials"],
  "scopes": ["orders.read"],
  "audiences": ["orders-api"]
}
```

| Value | Why |
|---|---|
| `client_credentials` | Token from client id and secret only |
| `scopes` | What the job may do. The API can check `orders.read`. |
| `audiences` | The API that accepts this job's token |
| No `directory`, no `redirectUris`, no `refresh_token` | No user is involved. The job simply requests a new token when the old one expires (30 minutes). |

### Example D: Application that receives users from another application (hand-off target)

```json
{
  "clientId": "app2",
  "name": "Application 2",
  "grants": ["handoff"],
  "scopes": ["app2.ui"],
  "audiences": ["app2-api"],
  "acceptsHandoffFrom": ["app1"]
}
```

| Value | Why |
|---|---|
| `handoff` | The target's gateway redeems the hand-off code with this grant |
| `acceptsHandoffFrom` | Required with `handoff`: the sources this application trusts |
| No `directory` | Users are not looked up here: the source vouched for them |
| No `refresh_token` | Hand-off tokens cannot be refreshed. The user returns through the source application after 30 minutes. |

The **source** application (example A or B) additionally lists `"handoffTargets": ["app2"]`. The source does **not** need the `handoff` grant. It just needs a signed-in user (`authorization_code` or `app_login`).

**A source that only has `client_credentials`** (a partner calling an API, with no user login at this server) cannot ask for a hand-off itself: the Auth Server needs a user token for that. Instead, the target's own API (registered with `handoffIssuerFor`) asks on its behalf, presenting the partner's service token; the source lists `handoffTargets` and `handoffRoles`. See [eKYC authentication](08-ekyc-authentication-registration.md).

### Example E: An API that only validates tokens

An API is **not** registered with `/admin/apps`. Use `POST /admin/resource-servers`. It has no grants or scopes to choose: the system gives it what it needs to call the introspection endpoint. See the [Admin API](03-admin-api.md#7-register-an-api-resource-server).

## 3. Which values for which application: decision table

| If the application... | `grants` | `scopes` | Also required |
|---|---|---|---|
| Is a browser app behind a gateway using the central login page | `authorization_code`, `refresh_token` | `openid` + one app scope | `redirectUris`, `directory`, `audiences` |
| Has its own login screen | `app_login`, `refresh_token` | one app scope | `directory`, `audiences` |
| Needs to sign users out everywhere (password change, disable) | add `client_credentials` | add `auth.revoke` | (must be the **same client** the users sign in with, see 5.4) |
| Is a service, partner or job | `client_credentials` | the scopes it needs | `audiences` |
| Receives users from another application | `handoff` | one app scope | `acceptsHandoffFrom`, `audiences` (no directory) |
| Sends users to another application | its normal login grant | | `handoffTargets` |
| Is an API that checks tokens | none: use `/admin/resource-servers` | none | |

```mermaid
flowchart TD
    A{Does a user sign in?} -- No --> C[Example C\nclient_credentials]
    A -- Yes --> B{Where does the user type the password?}
    B -- On the Auth Server's login page --> E[Example A\nauthorization_code + refresh_token\n+ openid + redirectUris + directory]
    B -- On the application's own screen --> F[Example B\napp_login + refresh_token\n+ directory]
    B -- Nowhere: arrives from another application --> G[Example D\nhandoff + acceptsHandoffFrom]
    E --> H{Must it end sessions on password change?}
    F --> H
    H -- Yes --> I[add client_credentials\n+ scope auth.revoke]
```

## 4. Grants in detail

| Grant | Requires at registration | Token endpoint call | Notes |
|---|---|---|---|
| `authorization_code` | `redirectUris` (at least one), `directory`. PKCE is always required. | After the browser returns with a code: `grant_type=authorization_code` | The gateway library does this. A refresh token is only issued if the client also has `refresh_token`. |
| `app_login` | `directory`. The client must use a **secret** (confidential client). | `grant_type=app_login` with `username`, `password` in the **body** | `openid` and `auth.*` scopes are refused. |
| `refresh_token` | Usually together with a login grant | `grant_type=refresh_token` | Each use gives a new refresh token. A reused old token revokes the session. |
| `client_credentials` | Nothing else. Scopes matter. | `grant_type=client_credentials`, optional `scope` | No user, so no `roles`, `uid` or `dir` claims. |
| `handoff` | `acceptsHandoffFrom` (the target needs at least one source to be useful) | `grant_type=handoff` with `code` | Token for 30 minutes, no refresh token, not usable to hand off again. |

Allowed grant values in `grants` are exactly these five. Anything else is refused (`Unsupported grant`). Standard grants not offered: implicit, password, device code, token exchange.

## 5. Scopes in detail

### 5.1 Types of scope

| Scope | Kind | Meaning | Who may have it |
|---|---|---|---|
| `openid` | Standard (OpenID Connect) | Asks for an ID token so the gateway can read who the user is | Only clients with `authorization_code`. Refused for `app_login` and `handoff`. |
| `auth.revoke` | Platform | Allows the caller to use `POST /admin/sessions/revoke` for **its own** users | Any client with `client_credentials`, given at registration |
| `auth.admin` | Platform | Allows the register, rotate-secret, enable, disable and hand-off-link admin calls | **Only the platform admin client**, created by the deployment (not through the API). Registration refuses it for applications. |
| Your own (`app`, `ekyc.app`, `orders.read`) | Application | Labels the Auth Server records and the API may check | Any client |

### 5.2 Rules

- Names are free text. Pick a clear pattern such as `<application>.<capability>`: `ekyc.app`, `orders.read`, `orders.write`.
- Scopes starting with `auth.` are reserved. Registration refuses any `auth.` scope except `auth.revoke`.
- A client can ask only for scopes in its registered list. `invalid_scope` otherwise.
- The request may leave `scope` out. For `app_login`, `handoff` and `client_credentials` the token then has **no scopes**. For browser sign-in the gateway asks for the scopes in its own settings (`openid,app` in the reference gateway). Make sure its settings match what you registered.
- A refresh does not widen the scopes: the new token has the same scopes as the original session.
- Scopes are not roles. A user's roles come from the application's verify service and are in the token as `roles`. A scope describes the **client's** permission, not the user's.

### 5.3 How scopes are used (and not used)

| Where | What happens |
|---|---|
| Token endpoint | Checks the requested scopes against the registered list |
| Admin calls | **Enforced**: `auth.admin` for `/admin/apps/**` and `/admin/resource-servers/**`, `auth.revoke` for `/admin/sessions/**`, and only tokens from `client_credentials` are accepted |
| Introspection | Scope list is returned to the API in the answer |
| The API (your code) | **Optional**: you may check `user.scopes()`. The library does not reject a token for missing scopes. |

So for ordinary applications a **single scope per client** is enough. Use several only when the API really distinguishes (for example read-only and read-write service clients).

### 5.4 The revoke rule that is easy to get wrong

`POST /admin/sessions/revoke` revokes the sessions of `<caller client id>:<userId>`. User tokens are issued with the subject `<client id the user signed in with>:<userId>`. So the client that calls the revoke API **must be the same client the users signed in through**. A separate `ekyc-backend` client cannot revoke users who signed in through `ekyc`.

That is why example A and B add `client_credentials` and `auth.revoke` to the **same** client. It also means the eKYC backend and the eKYC gateway use the same client secret for this call. Keep it in the secret store, and never in the browser.

## 6. Mistakes and their symptoms

| Symptom | Likely cause | Fix |
|---|---|---|
| `unauthorized_client`: "This client may not use the app_login grant" | `app_login` not in `grants` | Add the grant (the admin API cannot edit a client: ask for the SQL change, section 7) |
| `invalid_scope` ("Scope not allowed") | The scope was not registered for the client, or it is `openid` or `auth.*` on `app_login` or `handoff` | Register the scope, or stop asking for it |
| Login works but no refresh token is returned | `refresh_token` missing from `grants` | Add it |
| Registration `400`: "redirectUris is required for authorization_code" | `authorization_code` without redirect addresses | Add exact callback URL(s) |
| Registration `400`: "directory is required for user login grants" | `app_login` or `authorization_code` without a directory | Add the directory object |
| Registration `400`: "Scopes starting with 'auth.' are reserved" | An `auth.` scope other than `auth.revoke` | Remove it |
| Registration `400`: "acceptsHandoffFrom requires the 'handoff' grant" | Target missing the `handoff` grant | Add it |
| Registration `400`: "Unsupported grant" | A grant value outside the five | Use one of the five |
| `invalid_client` on `app_login` | Wrong secret, or a public client | Use the client secret |
| Revoke call returns 403 | Token lacks `auth.revoke`, or `clientId` in the body is not the caller | Add the scope and grant `client_credentials`; use the right client |
| API says 401 although login worked | Audience of the client does not equal the API's audience (not a grant or scope problem) | Fix `audiences` |
| Gateway sign-in fails after you changed scopes | Gateway asks for scopes not registered | Make the gateway's `scope` setting a subset of the registered scopes |

## 7. Changing grants or scopes later

The admin API cannot edit an application. Grants, scopes and redirect addresses are stored in `oauth2_registered_client` (stored as framework-formatted values) and need a **database change** done carefully by the platform team (see [Admin API, section 9](03-admin-api.md#9-not-available-through-the-api)). So decide the values before registering. If you are unsure whether you need `client_credentials` + `auth.revoke` for revoke, include them: an unused grant costs nothing but a secret with a little more power.

## 8. Quick checklist before you register an application

- [ ] Do users sign in? If no, only `client_credentials`
- [ ] Where is the password typed? Central page: `authorization_code`. Own screen: `app_login`
- [ ] Do users stay signed in? Add `refresh_token`
- [ ] Do you need to end sessions on password change or disable? Add `client_credentials` and scope `auth.revoke` on the same client
- [ ] Scopes: one clear scope per client, plus `openid` only for `authorization_code`, plus `auth.revoke` if needed
- [ ] `redirectUris` for `authorization_code`, matching the gateway callback exactly
- [ ] `directory` for every client that signs users in
- [ ] `audiences` equal to the API audience (separate from grants and scopes)
- [ ] Hand-off: target has `handoff` and `acceptsHandoffFrom`; source lists `handoffTargets`
