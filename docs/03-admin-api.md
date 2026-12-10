# Auth Server: Admin API Reference

**Audience:** platform admins, application backend developers, DevOps.
**Related pages:** [Onboarding guide](04-onboarding-guide.md) · [Technical reference](02-technical-reference.md)

All examples use the local development values (`http://localhost:9000`, client `platform-admin` with secret `platform-admin-secret`). **Never use these values outside local development.** In real environments the admin client secret comes from your secret store.

---

## 1. Access rules

| Rule | Detail |
|---|---|
| Base path | `/admin` |
| Authentication | `Authorization: Bearer <access token>` |
| Token type | Only **`client_credentials`** tokens are accepted. A token issued to a user is refused. |
| Scopes | `auth.admin` for `/admin/apps/**` and `/admin/resource-servers/**`. `auth.revoke` for `/admin/sessions/**`. Any other `/admin` path is denied. |
| Format | JSON request and response, `Content-Type: application/json` |
| Network | Expose to a private network only (the code does not filter by address) |
| Audit | Every change writes an audit event (see the table at the end) |

Scopes whose names start with `auth.` cannot be given to an application through the API, except `auth.revoke`. The admin client that holds `auth.admin` is created by the deployment (bootstrap or SQL), not by the API.

### 1.1 Get an admin token

```bash
curl -s -u platform-admin:platform-admin-secret \
  -d grant_type=client_credentials -d scope=auth.admin \
  http://localhost:9000/oauth2/token
# {"access_token":"...","scope":"auth.admin","token_type":"Bearer","expires_in":1799}
ADMIN=<access_token>
```

## 2. Error format

| HTTP | `error` | When |
|---|---|---|
| 400 | `invalid_request` | Validation failed, or the client or API named in the URL does not exist ("Unknown client", "Unknown resource server"). `error_description` says what. |
| 401 | | Missing, invalid or expired token |
| 403 | `access_denied` or none | Valid token without the required scope, or not a `client_credentials` token. `/admin/sessions/revoke` also answers 403 when `clientId` is not the caller. |
| 409 | `conflict` | Already exists (client id or audience) |

```json
{ "error": "invalid_request", "error_description": "redirectUris is required for authorization_code" }
```

## 3. Register an application

`POST /admin/apps`

Registers one application (client), its directory, its audience(s) and, optionally, its hand-off links, in one call.

### Request body (`AppSpec`)

| Field | Type | Required | Rules |
|---|---|---|---|
| `clientId` | string | yes | Pattern `[A-Za-z0-9][A-Za-z0-9_.-]{1,98}`. No `:`. Unique. |
| `name` | string | yes | Shown on the login page ("Sign in to continue to *name*") |
| `redirectUris` | string[] | when `authorization_code` is used | Exact-match redirect addresses. Required for `authorization_code`. |
| `scopes` | string[] | no | Scopes the client may ask for. Anything starting `auth.` is refused except `auth.revoke`. |
| `grants` | string[] | yes | Any of `authorization_code`, `app_login`, `refresh_token`, `client_credentials`, `handoff`. Others are refused. |
| `audiences` | string[] | no | Value(s) placed in `aud` of this client's tokens. Each must be the audience of the API that should accept them. |
| `directory` | object | when `app_login` or `authorization_code` is used | See 3.1. Login grants need a directory. |
| `handoffTargets` | string[] | no | Applications this one may send users to |
| `acceptsHandoffFrom` | string[] | no | Applications this one accepts users from. Needs the `handoff` grant. |
| `handoffRoles` | string[] | no | Roles this client may give to the people it hands off when a hand-off issuer asks on its behalf (a request can use these or a subset). Each 1-50 letters, digits, `.`, `_`, `-`; at most 50. |
| `handoffIssuerFor` | string[] | no | Targets this client may request hand-off codes for, on behalf of other clients (the eKYC API's client `ekyc-svc`). A client is either an issuer or a source (`handoffTargets`), not both. |

Which `grants` and `scopes` to choose for each kind of application is explained, with examples, in [Grants and scopes](06-grants-and-scopes.md).

### 3.1 `directory` object

| Field | Used by | Notes |
|---|---|---|
| `type` | both | `REMOTE` or `JDBC` |
| `verifyUrl` | REMOTE | `https` (plain `http` only for `localhost`) |
| `statusUrl` | REMOTE | same rule |
| `verifySecretRef` | REMOTE | **Name** of the secret, not the secret. The value is `authserver.secrets.<ref>` (environment variable `AUTHSERVER_SECRETS_<REF>`). |
| `jdbcUrl`, `jdbcUsername`, `jdbcSecretRef` | JDBC | Use a read-only database user. The password is looked up from the reference. |
| `authQuery` | JDBC | Select by `:username` returning `user_id`, `password_hash`, `display_name`, `status`, `roles` |
| `loadQuery` | JDBC | Same columns, selected by `:userId` |
| `passwordHashType` | JDBC | `BCRYPT` or `DELEGATING` |

### 3.2 Example (REMOTE directory, own login screen, an API audience)

```bash
curl -s -X POST http://localhost:9000/admin/apps \
  -H "Authorization: Bearer $ADMIN" -H "Content-Type: application/json" -d '{
    "clientId": "ilounge",
    "name": "iLounge",
    "grants": ["app_login", "refresh_token"],
    "scopes": ["app"],
    "audiences": ["ilounge-api"],
    "directory": {
      "type": "REMOTE",
      "verifyUrl": "https://ilounge.example.com/auth/verify",
      "statusUrl": "https://ilounge.example.com/auth/status",
      "verifySecretRef": "ilounge-verify"
    }
  }'
```

### Response `201 Created`

```json
{ "clientId": "ilounge", "clientSecret": "<shown once>" }
```

`Cache-Control: no-store`. **The secret is not stored in readable form and cannot be shown again.** If it is lost, rotate it (section 4).

### Behaviour

- Creates the client with `client_secret_basic` and `client_secret_post`, PKCE required, opaque tokens, 30-minute access tokens, refresh tokens that live for the idle timeout (1 h) and are not reused, no consent screen.
- Writes the directory row, the audience rows and the hand-off links (if given).
- A client with a login grant (`authorization_code` or `app_login`) must have a directory. `acceptsHandoffFrom` requires the `handoff` grant.
- Does **not** create the secret value for the directory (`ilounge-verify`). Set `AUTHSERVER_SECRETS_ILOUNGE_VERIFY` on the Auth Server nodes before the first login.
- Audit: `CLIENT_REGISTERED`.

## 4. Rotate a client secret

`POST /admin/apps/{clientId}/rotate-secret`

```bash
curl -s -X POST http://localhost:9000/admin/apps/ilounge/rotate-secret \
  -H "Authorization: Bearer $ADMIN"
# {"clientId":"ilounge","clientSecret":"<new, shown once>"}
```

The **old secret stops working at once**. Update the application, then roll out. Existing tokens stay valid. Audit: `CLIENT_SECRET_ROTATED`.

## 5. Switch an application's logins on or off

`POST /admin/apps/{clientId}/directory/disable` and `/directory/enable`

```bash
curl -s -X POST http://localhost:9000/admin/apps/ilounge/directory/disable -H "Authorization: Bearer $ADMIN"
```

Disabled means nobody of that application can sign in **or refresh** (refresh needs the directory). Existing access tokens work until they expire. The change takes effect within the directory refresh time (default 60 s) on every node. Audit: `DIRECTORY_DISABLED`, `DIRECTORY_ENABLED`. Response `200`: `{"clientId":"ilounge","directoryEnabled":false}`. It is refused (`400`) when the client has no directory.

## 6. Hand-off links

`GET /admin/apps/{clientId}/handoff-links` returns the current links:

```json
{ "clientId": "app1", "handoffTargets": ["app2"], "acceptsHandoffFrom": [], "handoffRoles": [], "handoffIssuerFor": [] }
```

`POST /admin/apps/{clientId}/handoff-links` replaces them and returns the resulting links in the same shape:

```bash
curl -s -X POST http://localhost:9000/admin/apps/app1/handoff-links \
  -H "Authorization: Bearer $ADMIN" -H "Content-Type: application/json" \
  -d '{ "handoffTargets": ["app2"] }'
```

| Field | Meaning |
|---|---|
| `handoffTargets` | Applications this one may send users to. Omitted or `null` = unchanged. `[]` = remove all. |
| `acceptsHandoffFrom` | Applications this one accepts users from. Omitted or `null` = unchanged. `[]` = remove all. Needs the `handoff` grant on this client. |
| `handoffRoles` | Roles for hand-offs asked for on this client's behalf. Omitted or `null` = unchanged. `[]` = remove all. |
| `handoffIssuerFor` | Targets this client may request codes for on behalf of others. Omitted or `null` = unchanged. `[]` = remove all. Refused if the client also has `handoffTargets`. |

Rules: at most 50 links per list, no link to itself. The other application does not have to be registered yet (only its id format is checked), so the order of registration does not matter. **A hand-off works only when both sides agree**, so register `handoffTargets` on the source and `acceptsHandoffFrom` on the target. Removing either side stops new hand-offs at once. Audit: `HANDOFF_LINKS_CHANGED`. Codes issued by an issuer on behalf of a client are audited as `HANDOFF_ISSUED_ON_BEHALF`.

## 7. Register an API (resource server)

`POST /admin/resource-servers`

```bash
curl -s -X POST http://localhost:9000/admin/resource-servers \
  -H "Authorization: Bearer $ADMIN" -H "Content-Type: application/json" \
  -d '{ "id": "ilounge-api", "audience": "ilounge-api", "name": "iLounge API" }'
# 201 {"clientId":"ilounge-api","clientSecret":"<shown once>"}
```

| Field | Meaning |
|---|---|
| `id` | The API's id. It becomes the **client id** the API uses to call introspection. |
| `audience` | The value an application's tokens must carry in `aud` for this API to see them as active. Unique. |
| `name` | Display name |

The call also creates the API's introspection client (grant `client_credentials`, no scopes). The API stores the secret as `auth.client.client-secret`. Audit: `RESOURCE_SERVER_REGISTERED`.

`GET /admin/resource-servers` lists them (`id`, `audience`, `name`, `introspectionClientId`, `enabled`). `POST /admin/resource-servers/{id}/disable` and `/enable` switch one off or on and answer `200` `{"id":"...","enabled":false}`. A disabled API sees every token as inactive, so all its calls fail with 401. Audit: `RESOURCE_SERVER_DISABLED`, `RESOURCE_SERVER_ENABLED`.

## 8. Sign a user out everywhere

`POST /admin/sessions/revoke`, scope `auth.revoke`. For the **application backend**, not for platform admins.

```bash
TOKEN=$(curl -s -u demo-ui:demo-ui-secret -d grant_type=client_credentials -d scope=auth.revoke \
  http://localhost:9000/oauth2/token | jq -r .access_token)

curl -s -X POST http://localhost:9000/admin/sessions/revoke \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{ "userId": "1001" }'
# {"revoked": 2}
```

| Field | Meaning |
|---|---|
| `userId` | The user's id **in the calling application's directory** |
| `clientId` | Optional. If sent it must equal the caller's own client id. An application can only revoke its own users. |

Revokes every session of `<caller>:<userId>`, across all clients (so tokens other applications got through a hand-off are revoked too). The response is the number of sessions revoked. To use it, the client needs the `client_credentials` grant and the `auth.revoke` scope registered. Audit: `REVOKE_ALL`.

Call it when a password is changed, an account is disabled or a user is removed.

## 9. Not available through the API

| Need | What to do today |
|---|---|
| Change redirect URIs, scopes, grants or token lifetimes of an existing application | Update `oauth2_registered_client` in the database (the API cannot edit) |
| Change audiences | Update `client_audience` |
| Change directory URLs or queries | Update `client_directory_config`. Picked up within 60 seconds. |
| Delete an application | Delete its rows (`oauth2_registered_client`, `client_directory_config`, `client_audience`, hand-off link rows) |
| Revoke by session id | Not exposed. Use revoke-all for the user. |

Make such changes through your normal change process and record them. They are not audited by the Auth Server.

## 10. Audit events written by the admin API

| Call | Event |
|---|---|
| Register application | `CLIENT_REGISTERED` |
| Rotate secret | `CLIENT_SECRET_ROTATED` |
| Enable or disable directory | `DIRECTORY_ENABLED`, `DIRECTORY_DISABLED` |
| Change hand-off links | `HANDOFF_LINKS_CHANGED` |
| Register API | `RESOURCE_SERVER_REGISTERED` |
| Enable or disable API | `RESOURCE_SERVER_ENABLED`, `RESOURCE_SERVER_DISABLED` |
| Revoke all sessions of a user | `REVOKE_ALL` |

Query them with:

```sql
SELECT event_time, event_type, client_id, subject, outcome, ip_address, detail
  FROM audit_event ORDER BY id DESC FETCH FIRST 50 ROWS ONLY;
```
