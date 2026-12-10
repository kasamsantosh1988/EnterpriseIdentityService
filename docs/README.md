# Auth Server Documentation

Central OAuth 2.0 / OpenID Connect authorization server. Applications keep their own user directories. The Auth Server owns the sign-in protocols, the client registry, tokens, sessions and the audit trail.

## Start here

| I am... | Read |
|---|---|
| A product owner, manager, partner or client reviewer | [1. Functional flows](01-functional-flows.md) |
| An architect, DevOps or security reviewer | [2. Technical reference](02-technical-reference.md) |
| A platform admin registering applications and APIs | [3. Admin API](03-admin-api.md) |
| An application team joining the platform | [4. Onboarding guide](04-onboarding-guide.md) |
| A developer changing the Auth Server or the gateway | [5. Developer guide](05-developer-guide.md) |
| A team protecting a **Java 8** API | [Legacy library](04-onboarding-guide.md#9-step-6-protect-your-api) and [technical reference 16.3](02-technical-reference.md#163-java-8-edition-auth-introspection-client-legacy) |
| Anyone deciding which `grants` and `scopes` to register for an application | [6. Grants and scopes](06-grants-and-scopes.md) |
| The eApps and eKYC registrations (BFFs, hand-off, internal service calls) | [7. eApps and eKYC registration](07-eapps-ekyc-registration.md) |
| eKYC only: partners and eApps with client_credentials, hand-off requested by the eKYC API, registrations and API payloads | [8. eKYC authentication](08-ekyc-authentication-registration.md) |

## The system in one picture

```mermaid
flowchart LR
    U[User] --> UI[Browser / Angular]
    UI -- cookie --> GW[Gateway / BFF]
    UI -. own login screen .-> BE[Application backend]
    GW -- login, refresh, logout --> AS[Auth Server]
    BE -- app_login, refresh, logout --> AS
    GW -- Bearer token --> API[Application API]
    API -- introspect --> AS
    AS -- verify, status --> VS[Application verify service\nown users and passwords]
    AS --- DB[(Oracle)]
```

## Key facts

| Topic | Fact |
|---|---|
| Users | Stay in each application. The Auth Server asks the application to verify a login. |
| Access token | Opaque, 30 minutes, validated by introspection |
| Refresh token | Rotates on every use. Reuse revokes the session. Idle 1 hour, absolute 10 hours. |
| Subject | `applicationId:userId` |
| Login methods | Central login page (with a gateway), the application's own login screen (`app_login`), service-to-service (`client_credentials`), hand-off between applications |
| Admin | Register applications and APIs, rotate secrets, switch logins, sign a user out everywhere |

## Implementation status

Built: all of the above. Not built: JWT access tokens, Active Directory / ADFS / Entra ID as a login source, single sign-on across applications, edit or delete calls for applications, shared rate-limit counters across nodes. Details in [Technical reference, section 15](02-technical-reference.md#15-security-controls-in-place-and-what-is-not-built).

Verification: the central login, `app_login`, token, refresh, revoke and gateway flows have been run locally. The `FlowsIT` integration tests and the hand-off flow have not been confirmed as run.

## Conventions

- Examples use local development values (`localhost:9000`, `demo-*`, `platform-admin-secret`). **Never use them outside local development.**
- Secrets are always shown as placeholders. Real secrets live in the secret store.
- Class names are relative to the root package `com.example.authserver` (your copy may use another root, for example `com.rsa.eis`).

## Suggested wiki structure

```
Auth Server
├── Home                  (this page)
├── 1 Functional flows
├── 2 Technical reference
├── 3 Admin API
├── 4 Onboarding guide
├── 5 Developer guide
├── 6 Grants and scopes
└── 7 eApps and eKYC registration
```

All pages are Markdown with Mermaid diagrams. Confluence needs a Mermaid macro or the diagrams exported as images. GitLab, GitHub, Azure DevOps and most wikis render them directly.
