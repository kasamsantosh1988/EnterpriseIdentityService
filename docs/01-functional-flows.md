# Auth Server: Functional Flows

**Audience:** product owners, application teams, partner teams, reviewers. No code knowledge needed.
**Related pages:** [Technical reference](02-technical-reference.md) · [Admin API](03-admin-api.md) · [Onboarding guide](04-onboarding-guide.md) · [Developer guide](05-developer-guide.md)

---

## 1. What the Auth Server is

The Auth Server is the one central place that signs people and systems in and hands out short-lived **tokens** that prove who they are. Applications then check those tokens before they serve a request.

The key design choice: **each application keeps its own users and passwords.** The Auth Server does not hold a user list. When someone signs in to an application, the Auth Server asks that application "is this username and password valid, and is the user still active?" and the application answers using its own rules.

| The Auth Server does | The Auth Server does not do |
|---|---|
| Runs the standard sign-in protocols (OAuth 2.0 / OpenID Connect) | Store users or passwords |
| Shows the central login page | Decide who is allowed to see which record (the application does that) |
| Issues, refreshes and revokes tokens | Replace an application's own account rules (lockout counting, password expiry, password change) |
| Limits repeated failed logins | |
| Keeps an audit trail of sign-ins and changes | |
| Tells an API whether a token is valid | |
| Lets a signed-in user move from one application to another (hand-off) | |

## 2. Key terms

| Term | Meaning |
|---|---|
| **Application (client)** | A system that signs users in through the Auth Server. It is registered once and gets a client id and a client secret. |
| **Application backend** | The server side of an application. It holds the client secret. Browsers and mobile apps never see it. |
| **Gateway (BFF)** | A small web server in front of an application's UI. It does the browser sign-in, keeps the tokens on the server side, and gives the browser only a session cookie. |
| **API (resource server)** | A service that must check a token before answering. It is registered once too. |
| **Directory** | An application's own list of users. The Auth Server reaches it either through the application's **verify service** (recommended) or by reading its database. |
| **Verify service** | Two small web endpoints an application exposes: "check this login" and "look up this user". |
| **Access token** | A random-looking string, valid for 30 minutes, that the UI sends to the API. It carries no readable data, so the API asks the Auth Server what it means. |
| **Refresh token** | A longer-lived string the application backend or gateway uses to get a new access token without asking the user to sign in again. It changes every time it is used. |
| **Session** | One sign-in of one user. It ends when the user logs out, when it is idle too long, or when its maximum age is reached. |
| **Audience** | Which API a token is meant for. An API only accepts tokens that name it. |
| **Subject** | Who the token is about, written as `applicationId:userId`, for example `ilounge:1001`. The prefix keeps users of different applications apart. |

## 3. Who does what

| Actor | Role in the flows |
|---|---|
| **User** | Types a username and password, or arrives through a link from another application. |
| **UI** (browser or Angular app) | Shows screens. Never holds the client secret. |
| **Gateway** | Starts the browser sign-in, stores tokens server side, relays calls to APIs. |
| **Application backend** | Alternative to the gateway for applications with their own login screen. |
| **Auth Server** | Checks the login with the application's directory, issues and revokes tokens. |
| **Application verify service** | Answers "is this login valid?" for its own users. |
| **API** | Checks each incoming token with the Auth Server (with a short cache). |
| **Platform admin** | Registers applications and APIs, rotates secrets, switches an application on or off. |

## 4. Four ways to get a token

| Way | Used when | Who sends the password |
|---|---|---|
| **A. Central login page** | A browser application wants the Auth Server to show the sign-in page. | The user, on the Auth Server's page |
| **B. The application's own login screen** (`app_login`) | The application wants to keep its own screen and look. | The user, on the application's screen. The backend forwards it. |
| **C. Service to service** (`client_credentials`) | A system (a partner, a batch job) calls an API with no user involved. | Nobody. The system proves itself with its client id and secret. |
| **D. Hand-off** | A signed-in user of application 1 opens a page of application 2 without signing in again. | Nobody. Application 1 vouches for the user. |

---

## 5. Flow A: central login page (browser)

The user opens an application page. The gateway notices there is no session and sends the browser to the Auth Server's login page. After a successful sign-in the browser returns to the application.

```mermaid
sequenceDiagram
    autonumber
    actor U as User
    participant UI as Browser / Angular app
    participant GW as Gateway
    participant AS as Auth Server
    participant DIR as Application verify service
    U->>UI: Opens the application
    UI->>GW: Request (no session)
    GW-->>UI: Redirect to the Auth Server login
    UI->>AS: Authorization request
    AS-->>UI: Login page
    U->>AS: Username and password
    AS->>DIR: Is this login valid?
    DIR-->>AS: SUCCESS, user id, name, roles
    AS-->>UI: Redirect back to the gateway with a one-time code
    UI->>GW: One-time code
    GW->>AS: Exchange code for tokens (gateway proves itself with its secret)
    AS-->>GW: Access token, refresh token
    GW-->>UI: Session cookie (tokens stay on the server)
    UI->>GW: API calls with the cookie
```

What the user sees:

1. The application's page, then the Auth Server login page titled "Sign in to continue to *Application name*".
2. After a correct login, the original application page.
3. If the login page is opened directly (not from an application) it shows only a note to start from the application.

What the Auth Server checks before it lets the login through:

| Check | Result when it fails |
|---|---|
| The sign-in must have started from a registered application | Generic "Invalid username or password" |
| Too many failed attempts (per address, per user, per application) | "Too many failed attempts. Please wait a few minutes and try again." |
| The application's directory says the password is wrong | "Invalid username or password." (the same message for an unknown user, so nothing is revealed) |
| The password was right but the account is locked | "This account is locked. Please contact your administrator." |
| The password was right but the account is disabled | "This account is not active. Please contact your administrator." |
| The password was right but it has expired or must be changed | "Your password has expired. Change it in the application, then sign in again." |
| The application's directory could not be reached | "Sign-in is temporarily unavailable. Please try again shortly." (this is never reported as a wrong password) |

Notes:

- Locked, disabled and expired are only reported **after** the password was correct, so nobody learns an account's state without knowing its password.
- A browser that is signed in for application A and then opens the sign-in for application B is asked to sign in again. There is no single sign-on across applications today (see section 15).

## 6. Flow B: the application's own login screen

The application keeps its own login screen. Its backend sends the username and password to the Auth Server over a server-to-server call.

```mermaid
sequenceDiagram
    autonumber
    actor U as User
    participant UI as Application UI
    participant BE as Application backend
    participant AS as Auth Server
    participant DIR as Application verify service
    U->>UI: Types username and password
    UI->>BE: Login request
    BE->>AS: app_login with username and password (client id and secret)
    AS->>DIR: Is this login valid?
    DIR-->>AS: SUCCESS, user id, name, roles
    AS-->>BE: Access token and refresh token
    BE-->>UI: Session cookie (tokens stay in the backend)
```

- Only applications that authenticate with a secret may use this. This is what stops anyone who merely knows an application's id from guessing passwords through the Auth Server.
- The same checks, limits and messages as flow A apply. The backend receives an error code instead of a page (see section 14).
- The user is told the same things as in flow A, in the application's own words.

## 7. Flow C: calling an API

```mermaid
sequenceDiagram
    autonumber
    participant UI as UI or gateway
    participant API as Application API
    participant AS as Auth Server
    UI->>API: Request with "Authorization: Bearer access token"
    API->>API: Seen this token recently?
    alt Not seen or cache expired
        API->>AS: Introspect the token (API proves itself)
        AS-->>API: Active, subject, user id, roles, audience, expiry
        API->>API: Remember the answer
    end
    API-->>UI: Response, or 401 if the token is not valid
```

- The API receives: whether the token is **active**, the **subject** (`application:userId`), the **user id**, the **roles**, the **audience** and the **expiry**.
- An API only sees a token as active if the token's audience names that API. For any other token the Auth Server answers "not active", the same as for an unknown token.
- The API remembers a positive answer for up to 60 seconds (adjustable), never past the token's own expiry. So after a logout or an admin revoke, an API can still accept the old token for up to that cache time.
- If the Auth Server cannot be reached and the token is not in the cache, the API answers **503 with Retry-After** instead of letting the request through.

## 8. Flow D: staying signed in (refresh) and session rules

```mermaid
sequenceDiagram
    autonumber
    participant GW as Gateway or backend
    participant AS as Auth Server
    participant DIR as Application verify service
    GW->>AS: Refresh with the current refresh token
    AS->>AS: Session still valid? (not revoked, within 10 hours)
    AS->>DIR: Is this user still active? What are the roles now?
    alt User gone or disabled
        AS-->>GW: Refused, session revoked
    else Directory unreachable
        AS-->>GW: Try again later (refresh token not used up)
    else OK
        AS-->>GW: New access token and a NEW refresh token
    end
```

| Rule | Behaviour |
|---|---|
| Access token life | 30 minutes |
| Idle limit | A session ends if its refresh token is not used for 1 hour. Every refresh gives a new refresh token with a fresh 1 hour. |
| Absolute limit | A session ends 10 hours after the login, however active the user is. After that a refresh is refused and the user signs in again. |
| Re-check at refresh | The user is looked up again in the application's directory. A missing or disabled user loses the session. The new token carries the roles read just now, so role changes take effect within one access-token life. |
| Directory down at refresh | The request fails with "temporarily unavailable". The refresh token is **not** used up, so the application simply tries again. |
| Refresh token rotation | The old refresh token stops working as soon as it is replaced. The application must keep the new one. |
| Lost response, retry | An old token presented again within 10 seconds is refused quietly. |
| Token theft detection | An old token presented again **after** 10 seconds is treated as stolen. The whole session is revoked. |

## 9. Flow E: logging out and revoking

| Action | Who calls it | Effect |
|---|---|---|
| **Logout** | Gateway or application backend, when the user clicks "log out" | The refresh token is revoked at the Auth Server. The access token stops working with it (APIs notice within their cache time). This ends **this** session only. A handed-off session (no refresh token) is ended by revoking its access token. |
| **Logout through the browser** | A browser application using OpenID Connect logout | Ends the central login session and revokes the tokens of that session. |
| **Admin: sign a user out everywhere** | An application backend, when a password is changed or an account is disabled | All sessions of that user are revoked, including tokens that other applications received for that user through a hand-off. An application can only do this for its own users. |
| **Admin: switch off an application's logins** | Platform admin | Nobody of that application can sign in or refresh until it is switched on again. |

## 10. Flow F: service to service

A partner system or a batch job calls an API with no user involved.

1. The system sends its client id and secret to the token endpoint asking for the permissions (scopes) it needs.
2. It receives an access token valid for 30 minutes, meant for the API's audience.
3. It calls the API with that token. The API checks it the same way as in flow C. For such tokens the "user id" is empty, and the API treats the caller as a service.
4. There is no refresh token. When the token expires, the system asks for a new one.

## 11. Flow G: hand-off between applications

Use it when application 1 links to a page of application 2 and application 2 has no user list of its own. Application 1 vouches for the user it signed in. The Auth Server gives application 2 a short token for that user.

```mermaid
sequenceDiagram
    autonumber
    actor U as User
    participant UI1 as Application 1 UI
    participant BE1 as Application 1 backend
    participant AS as Auth Server
    participant GW2 as Application 2 gateway
    participant API2 as Application 2 API
    U->>UI1: Clicks the link to application 2
    UI1->>BE1: Hand me off to application 2
    BE1->>AS: Hand-off request (user token, target, optional context)
    AS->>AS: Both applications agreed to this link? User token valid?
    AS-->>BE1: One-time code, valid 60 seconds
    BE1-->>UI1: Redirect to application 2 with the code in the address
    UI1->>GW2: Open page with the code
    GW2->>AS: Exchange the code (application 2 proves itself)
    AS-->>GW2: Access token for application 2 and the context
    GW2-->>UI1: Redirect to the same page without the code, session cookie set
    UI1->>GW2: Read the context once
    UI1->>API2: Calls with the cookie
```

Agreements and limits:

| Topic | Rule |
|---|---|
| Both sides must agree | Application 1 lists application 2 as a place it may send users **and** application 2 lists application 1 as a source it accepts. If either is removed, new hand-offs stop at once. |
| The code | One use only, valid 60 seconds, only for application 2. It is stored only as a hash. |
| The context | Optional text from application 1 (for example an encrypted proposal and quote number), up to 2048 printable characters. It is handed to application 2 once and then wiped. Application 1 should encrypt anything sensitive. |
| The user | Is **not** looked up in application 2. Application 1 vouched for them. The token's subject is `application1:userId` and it says which application it came from. |
| The token | 30 minutes, for application 2's audience, no refresh token. When it expires the user must come through application 1 again. A handed-off token cannot be handed off again. |
| Revoking | Revoking a user of application 1 also revokes the tokens application 2 received for that user. |
| Audit | Every request, refusal and use of a hand-off code is recorded. |

## 12. Flow H: registering applications and APIs (platform admin)

A platform admin (with a special admin client) registers each **application** and each **API** through the admin API. A new application gets its secret **once**, at registration. The step-by-step procedure is in the [Onboarding guide](04-onboarding-guide.md), and every call is described in the [Admin API](03-admin-api.md).

## 13. Safeguards in plain words

| Safeguard | What it protects |
|---|---|
| Client secrets are stored only as one-way hashes and shown once | A database leak does not reveal secrets |
| Tokens are random strings, not readable data | Nothing about the user can be read from a stolen token, and a token can be cancelled at once |
| Sign-in codes use PKCE | A stolen code cannot be exchanged by someone else |
| Refresh tokens rotate, with theft detection | A copied refresh token ends the whole session |
| Login limits per address, per user and per application | Password guessing is slowed |
| Account state is shown only after a correct password | Nobody learns who has an account or whether it is locked |
| An API only sees tokens meant for it | One API cannot read another API's tokens |
| The application's own checks stay in the application | Lockout rules, hashing and password expiry are unchanged |
| Everything important is audited | Sign-ins, failures, refreshes, revokes, registrations and hand-offs can be traced. No passwords or tokens are written to the audit trail. |
| Directory failures never turn into "wrong password" | Users are not locked out by an outage, and outages are visible |

## 14. What an application sees when something goes wrong

These are the answers from the token endpoint (flows B, C and refresh). The body is JSON with `error` and, where useful, `error_description`.

| HTTP | `error` | What it means | What to do |
|---|---|---|---|
| 400 | `invalid_grant` | Wrong username or password, or the refresh token is invalid, expired or revoked, or the session ended | Ask the user to sign in again |
| 400 | `invalid_grant` + `account_locked`, `account_disabled`, `password_expired` | The account state in the application's directory | Show the matching message |
| 400 | `invalid_request`, `invalid_scope`, `unauthorized_client`, `unsupported_grant_type` | The request or the registration is wrong | Fix the request or the registration |
| 401 | `invalid_client` | Wrong client id or secret | Check the credentials |
| 429 | `too_many_attempts` | A login limit was reached | Wait for the `Retry-After` seconds |
| 503 | `temporarily_unavailable` | The application's directory could not be reached. The refresh token was not used up. | Retry shortly |
| 500 | `server_error` | Auth Server problem | Raise it with the platform team |

## 15. Limits and things to know today

- **No single sign-on between applications.** A login belongs to one application. Opening another application's sign-in asks again. Hand-off (flow G) covers the case of moving a user from one application to another.
- **Hand-off sessions cannot be refreshed** and last the access token's 30 minutes.
- **One directory per application id.** Two applications that share one user list need two registrations for now.
- **Login limits are counted per Auth Server node.** With several nodes the effective limit is the limit multiplied by the number of nodes.
- **An API may accept a revoked token for up to its cache time** (60 seconds by default).
- **The admin API cannot yet edit or delete an application or change its redirect addresses or audiences.** These are changed in the database by an administrator for now.
- **Sign-in by Windows (Active Directory) credentials** works today through the application's verify service, which does that check itself. A direct Active Directory sign-in through the Auth Server is not built.
- **Access tokens are opaque.** Signed (JWT) access tokens are not offered.
