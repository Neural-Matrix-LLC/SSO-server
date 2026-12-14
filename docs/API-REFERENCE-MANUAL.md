# SSO-server API Reference Manual

For developers of **clients** (browser SPAs, native apps, scripts, MCP clients, server-side "BFF" apps) and
**services** (back-ends that accept SSO tokens). As-built reference for `main` (v1.3f): every fact here comes from
`ssoproject/urls.py`, `sso/*.py`, `application/*.py` and `adminui/` and matches [ARCHITECTURE.md](ARCHITECTURE.md)
§8–9. Everything described is implemented except the items listed as future in [TODOS.md](../TODOS.md) (sign-up,
password reset, hosted login / PKCE).

## Contents

- [1. Basics](#1-basics)
- [2. Client developers](#2-client-developers)
- [2.0 Contract for any language](#20-contract-for-any-language)
- [3. Service developers](#3-service-developers)
- [4. Endpoint reference](#4-endpoint-reference)
- [5. Token claims](#5-token-claims)
- [6. Error codes](#6-error-codes)
- [7. Feature history (v1.2–v1.3)](#7-feature-history-v12v13)
- [8. Admin REST API (v1.3a)](#8-admin-rest-api-v13a)
- [9. Devices and on-behalf-of (v1.3b)](#9-devices-and-on-behalf-of-v13b)
- [10. Signed webhooks (v1.3c)](#10-signed-webhooks-v13c)
- [11. Admin web UI (v1.3d)](#11-admin-web-ui-v13d)

## 1. Basics

- Base URL = the SSO issuer, e.g. `https://sso.example.com`. No trailing slashes on paths.
- JSON only. A request body is a JSON object with `Content-Type: application/json` (else 415). Omit `Accept`, or send a value that allows JSON (else 406). Headers, fields and call order: [§2.0](#20-contract-for-any-language).
- Errors are always `{"error": "<code>", "detail": "<text>"}`.
- Tokens: RS256 JWTs with `kid` header. Access token 15 min (`expires_in: 900` by default), refresh token 7 days,
  rotated on every refresh (the old one is blacklisted).
- Signing keys stay on the server. A client does not install the private-key file or the public-key file ([§2.0](#20-contract-for-any-language)).
- TLS: call `https://`. A client has no client certificate and no private CA file of its own. A public CA (Let's Encrypt) is already in the system trust store. The dev self-signed certificate must be trusted explicitly ([§2.0](#20-contract-for-any-language)).
- Rate limits (defaults): login 10/min per IP and 5/min per username; refresh + logout 60/min per IP. 429 carries
  `Retry-After`.

```mermaid
flowchart LR
  C["Client"] -- "1 login" --> SSO["SSO-server"]
  SSO -- "2 access (+ refresh) token" --> C
  C -- "3 Bearer access token" --> S["Service"]
  S -- "4 JWKS (cached) or introspect" --> SSO
  C -- "5 refresh before exp" --> SSO
```

## 2. Client developers

§2.0 is the contract: the settings a client depends on, every header and body field, and the order of calls. The curl, JavaScript and Python later in this section are examples of that contract.

### 2.0 Contract for any language

Any HTTP client can implement this. Paths are joined onto the issuer with no extra slash: `{issuer}/api/v1/auth/login`.

#### Settings the client depends on

These are server settings (`ssoproject/settings.py`). The client does not send their names. Ask the operator for any value that is not the default. An unmodified server behaves as the defaults say.

| Setting | Default | What the client does about it |
|---|---|---|
| `SSO_ISSUER` | required public base URL, no trailing slash | Base URL of every call. The host must also be in `SSO_ALLOWED_HOSTS`, or the SSO answers 400 `invalid_request`. |
| `SSO_SSL_REDIRECT` | on when the server is not in debug | Call `https://`. A client that follows the HTTP→HTTPS 301 can turn a POST into a GET. `/healthz` answers on HTTP as well. |
| `SSO_CORS_ALLOWED_ORIGINS` | empty | Browser mode. The page origin (scheme, host, port, no path) must be one entry, character for character. |
| `SSO_COOKIE_NAME` | `sso_refresh` (fixed) | Browser mode. The HTTP stack stores it. It is HttpOnly, so application code cannot read it. |
| `SSO_COOKIE_PATH` | `/api/v1/auth/` (fixed) | The cookie is sent only to URLs under that path. |
| `SSO_COOKIE_DOMAIN` | unset (host-only) | The cookie belongs to the issuer host. |
| `SSO_COOKIE_SECURE` | `true` | The browser stores the cookie on HTTPS. |
| `SSO_COOKIE_SAMESITE` | `Lax` | A Lax cookie is sent on same-site calls (`https://app.example.com` → `https://sso.example.com`). A page on another registrable domain does not send it on `fetch`. That deployment needs the operator to set `SSO_COOKIE_SAMESITE=None` (`Secure` stays true). |
| `SSO_ACCESS_TTL_MIN` | `15` | Returned as `expires_in` (seconds) on login and refresh. Schedule the next refresh from `expires_in`. |
| `SSO_REFRESH_TTL_DAYS` | `7` | Not a response field. The refresh token, and in browser mode the cookie `Max-Age`, lasts this long from the login or refresh that issued it (604800 seconds at the default). Each successful refresh replaces it and starts the window again. After a gap longer than the window, refresh returns 401 and the user logs in again. |
| `SSO_AUDIENCE` | `myfin-services` | User clients do not send it. A service that verifies tokens locally must expect this `aud` (§3.2). |
| `SSO_IP_BINDING_MODE` | `NOIP` | The client does not send the `cip` claim. `ENFORCE`: refresh, or a service introspect, from a different IP revokes the session (401 / `active: false`) and the user logs in again. `WARNING`: the call is allowed and logged. A BFF sends the browser's IP as `client_ip` so the bound address is the user's. |
| `SSO_REFRESH_REUSE_GRACE_SECONDS` | `10` | A second use of the same refresh token inside this window is 401 and the session stays. After the window the session is revoked. Keep one refresh in flight per session. |
| `SSO_THROTTLE_LOGIN` | `10/min` per IP | 429 `rate_limited` and a `Retry-After` header (integer seconds). |
| `SSO_THROTTLE_LOGIN_USER` | `5/min` per username | Same 429 shape. Counts the username, not the IP. |
| `SSO_THROTTLE_REFRESH` | `60/min` per IP | Covers `/refresh` and `/logout`. |

#### What the client itself is configured with

| | Browser SPA | Native, CLI, script, MCP | BFF (your server logs the user in) |
|---|---|---|---|
| Base URL | issuer | issuer | issuer |
| `client` on login | omit, or `"browser"` | `"native"` | `"native"` |
| Refresh token lives in | the cookie, stored by the HTTP stack | `refresh_token` in the response, then a keychain or equivalent | your server-side session |
| Access token lives in | memory | memory | your server-side session |
| Also required | the page origin listed in `SSO_CORS_ALLOWED_ORIGINS`; credentialed requests | | ServiceClient `client_id` and `client_secret`; the end-user IP as `client_ip` on login, refresh and logout |

`"native"` is required off-browser. The default `"browser"` puts the refresh token only in `Set-Cookie` and omits `refresh_token` from the JSON. Keep both tokens out of `localStorage`, query strings and logs.

#### Signing keys

`scripts/gen_keys.sh` writes two PEM files for the SSO process only: `NAME.private.pem` (`SSO_JWT_PRIVATE_KEY`) and `NAME.public.pem` (`SSO_JWT_PUBLIC_KEYS`). The server signs every access token and refresh token with the private key (RS256) and publishes the matching public key at `GET {issuer}/.well-known/jwks.json`.

A client does not receive either file and does not configure a path to them. Login, refresh, logout and `/me` succeed with the issuer URL and the credentials in the table above.

| Caller | What authenticates the call | SSO key files |
|---|---|---|
| Browser, native app, CLI, script, MCP client | Username and password, then `Authorization: Bearer <access token>` | None |
| BFF | Those, plus ServiceClient Basic and `client_ip` | None |
| Service that verifies the JWT itself | The user's access token | None on disk. Read the public keys from `{issuer}/.well-known/jwks.json` (§3.2). |
| Service that calls introspect | ServiceClient `client_id` and `client_secret` | None. The SSO checks the signature. |

The access token is the credential a service accepts. The private key is what lets the SSO mint tokens, so it stays on the server. When the operator rotates keys, the JWKS document gains the new public key and a verifier refetches it (§3.4). No client is redeployed with a new PEM file.

A paired device (§9) has a separate Ed25519 key of its own. The device keeps that private key and registers only the public key at `POST /api/v1/devices`. That key is the device's assertion key, not the SSO signing key.

#### TLS

The API is HTTPS. It is not mutual TLS: a client does not present a client certificate, and it is not given a CA certificate of its own.

Trust the certificate the server presents, and leave verification on:

| Server certificate | What the client trusts |
|---|---|
| Public CA (Let's Encrypt or another CA already in the system trust store) | Nothing extra. Pass the `https://` issuer URL. The Python `sso-client` package does this: `httpx` uses the default trust store, and `SSOConfig` has no CA setting. |
| Dev / bootstrap self-signed certificate (`docker/certs/selfsigned.crt`, or `SSO_CERTS_DIR` / `SSO_TLS_CERT_FILE`) | That file, as a trust anchor. `curl --cacert docker/certs/selfsigned.crt`, `SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS`, or the HTTP client's verify option. `scripts/sso_login_check.py` pins this file for the issuer host unless you pass `--cacert` or `--insecure`. |

`SSO_DB_SSL_CA` is the CA the SSO server uses for MySQL. `SSO_WEBHOOK_CA_FILE` is the CA the SSO server uses when it calls a webhook receiver. Neither is a setting for a client calling the SSO. The JWT PEM files in [Signing keys](#signing-keys) sign tokens; they do not authenticate the TLS connection.

#### Rules on every call

- A body is one JSON object, UTF-8, with `Content-Type: application/json`. A form body is 415. A JSON array or a JSON string is 400. Cookie-mode refresh and logout send `{}`; an empty body labelled `application/json` is 400.
- Omit `Accept`, or send a value that allows `application/json` (`application/json`, `*/*`). `Accept: text/html` is 406 `not_acceptable`.
- Unknown JSON fields are ignored. A wrong type, a value that is too long, or a `client` other than `browser` or `native` is 400 `invalid_request`.
- `username` is trimmed. `password` is not: spaces in it count.
- `204` (logout, logout-all) has an empty body. Read the status before parsing JSON.
- Login and refresh responses carry `Cache-Control: no-store` and `Pragma: no-cache`.
- `401` from login, refresh or logout can include `WWW-Authenticate: Basic realm="sso-service-client"`. `401` from `/me` and `/logout-all` can include `WWW-Authenticate: Bearer realm="sso", error="invalid_token"`.
- Browser mode: the browser sets `Origin`. The page must be an allowed origin, and the call must be credentialed so the cookie is stored and sent (`credentials: "include"`, or a cookie jar). A non-browser stack that uses cookie mode sends `Origin` itself, equal to an allowed origin, and stores `Set-Cookie`.
- Native mode is selected by a non-empty `refresh_token` in the body. `Origin` is not checked then. A refresh or logout body without `refresh_token` and without an allowed `Origin` is 403 `origin_not_allowed`.
- Send one `Authorization` scheme. `/me` and `/logout-all` use `Bearer <access token>`. A BFF uses `Basic` with `base64(UTF-8(client_id + ":" + client_secret))` on login, refresh and logout. The user's password is a JSON field, not the Basic password. A refresh token is not a Bearer token.
- From a browser, `Content-Type` and `Authorization` are on the CORS allow-list. `X-SSO-Reauth`, `X-Request-ID`, `X-SSO-User-Token` and `X-SSO-Client-IP` are not, so a page on another origin cannot send them. Those headers belong to server-side callers (§8, §9).

#### Fields

Login, `POST /api/v1/auth/login`:

| Field | Required | Notes |
|---|---|---|
| `username` | yes | String, ≤ 254. A value containing `@` is looked up as an email, case-insensitively, and matches only when exactly one user has that email. |
| `password` | yes | String, ≤ 4096. |
| `client` | no | `"browser"` (default) or `"native"`. |
| `client_ip` | no | Used only when `Authorization: Basic` names an active ServiceClient. Any other caller: the field is ignored. With valid Basic, a non-IP value is 400. Omitted with valid Basic: the SSO uses the TCP peer. |

Refresh, `POST /api/v1/auth/refresh`, and logout, `POST /api/v1/auth/logout`:

| Field | Required | Notes |
|---|---|---|
| `refresh_token` | native: yes. browser: omit | String, ≤ 8192. A non-empty value selects native mode. |
| `client_ip` | no | Same rule as login. Send the same end-user IP you sent at login, on refresh and on logout. |
| `keep_jobs` | logout only | JSON boolean, default `false`. `"true"`, `1` and `"yes"` are 400 and the session is left as it was. |

`POST /api/v1/auth/logout-all` and `GET /api/v1/auth/me` take no body. Both send `Authorization: Bearer <access token>`.

`200` from login and refresh:

| Field | Notes |
|---|---|
| `access_token` | RS256 JWT |
| `token_type` | `"Bearer"` |
| `expires_in` | Access-token lifetime in seconds |
| `user` | `id` (number), `username`, `email`, `first_name`, `last_name`, `is_staff` (boolean), `groups` (sorted names), `perms` (sorted `application.*` strings) |
| `refresh_token` | Present in native mode. Absent in browser mode; the refresh token is the `Set-Cookie` |

`user.id` is a JSON number. The access token's `sub` is that id written as a decimal string (`42` and `"42"` are the same user). `GET /me` returns this user object as the whole body, re-read from the database. The login and refresh `user` is a snapshot taken at issue time.

Browser `Set-Cookie` (defaults): `sso_refresh=<jwt>; HttpOnly; Secure; SameSite=Lax; Path=/api/v1/auth/; Max-Age=604800`.

#### Suggested sequence

```mermaid
sequenceDiagram
  autonumber
  participant C as Client
  participant SSO as SSO-server
  participant Svc as Service
  Note over C,SSO: App start. Browser sends the cookie. Native and BFF send the stored refresh token.
  C->>SSO: POST /api/v1/auth/refresh
  alt 200
    SSO-->>C: new access_token and a new refresh token
  else 401 or 403
    C->>SSO: POST /api/v1/auth/login
    SSO-->>C: access_token, user, refresh token
  end
  opt current groups and perms
    C->>SSO: GET /api/v1/auth/me
    SSO-->>C: user
  end
  C->>Svc: Authorization Bearer access_token
  alt service answers 401
    C->>SSO: POST /api/v1/auth/refresh
    SSO-->>C: new tokens
    C->>Svc: retry that call once
  else service answers 403
    Note over C: the user lacks the permission; leave the session in place
  end
  Note over C,SSO: One refresh in flight, about 60 seconds before expires_in
  C->>SSO: POST /api/v1/auth/logout
  SSO-->>C: 204
```

1. **Restore**, on startup. Browser: `{}` with credentials. Native: `{"refresh_token":"<stored>"}`. BFF: that native body, plus `Authorization: Basic` and `"client_ip":"<end-user IP>"`. On `200`, replace the access token. In native and BFF mode, store the new `refresh_token` before any other SSO call. On `401` or `403`, go to step 2. On `429` or `5xx`, keep the current access token until `expires_in` and retry later (§2.7).
2. **Login**, when restore did not return 200. Browser: `{"username":"…","password":"…"}`. Native: add `"client":"native"`. BFF: the native body, Basic, and `client_ip` set to the browser IP your services will later report. On `200`, store tokens as in the table above. This `sid` is a new session.
3. **`GET /api/v1/auth/me`** when the UI needs current `groups` and `perms`. `Authorization: Bearer <access token>`.
4. **Call the service** with `Authorization: Bearer <access token>`. This request goes to the service, not to the SSO. On `401`, run step 5 once and retry the service call once. On `403`, show the missing permission and do not refresh.
5. **Refresh**, one at a time, about 60 seconds before `expires_in` runs out, and after a service `401`. Same bodies as step 1. On `401` or `403` from refresh, drop the session and return to step 2.
6. **Logout.** This device: browser `{}` or `{"keep_jobs":true}`; native includes `refresh_token`; BFF also sends Basic and `client_ip`. Expect `204`, then drop the access token. Everywhere: `POST /api/v1/auth/logout-all` with the Bearer access token (browser: credentials included, so the cookie is cleared), then drop the access token.

`keep_jobs: true` still ends the SSO session. Services then detach that session's long-running jobs instead of stopping them (§2.6).

### 2.1 Choose a mode

| Client | Mode | Refresh token lives in |
|---|---|---|
| Browser SPA on an origin in `SSO_CORS_ALLOWED_ORIGINS` | `"client": "browser"` (default) | HttpOnly cookie `sso_refresh`, path `/api/v1/auth/` |
| Native app, CLI, script, MCP client | `"client": "native"` | response body; store it securely (OS keychain) |
| Server-side web app (BFF, e.g. llm-wiki-svc) | native + ServiceClient Basic + `client_ip` | your server-side session store |

Keep the access token in memory only. Never put tokens in `localStorage` or URLs.

### 2.2 Login

curl (native):

```bash
curl -sS https://sso.example.com/api/v1/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"username":"thomas","password":"correct horse","client":"native"}'
```

Response 200:

```json
{
  "access_token": "eyJ...", "token_type": "Bearer", "expires_in": 900,
  "user": {"id": 42, "username": "thomas", "email": "thomas@example.com", "first_name": "Thomas",
           "last_name": "Choi", "is_staff": false, "groups": ["trader"], "perms": ["application.app1"]},
  "refresh_token": "eyJ..."
}
```

`username` may also be an email address (case-insensitive, must match exactly one user).

JavaScript (browser SPA, cookie mode):

```js
const SSO = "https://sso.example.com";
let accessToken = null, expiresAt = 0;

async function login(username, password) {
  const r = await fetch(`${SSO}/api/v1/auth/login`, {
    method: "POST", credentials: "include",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ username, password }),          // client defaults to "browser"
  });
  const body = await r.json();
  if (!r.ok) throw Object.assign(new Error(body.detail), { code: body.error, status: r.status,
                                   retryAfter: r.headers.get("Retry-After") });
  accessToken = body.access_token;
  expiresAt = Date.now() + body.expires_in * 1000;
  return body.user;
}
```

Python (native):

```python
import requests
SSO = "https://sso.example.com"

def login(username: str, password: str) -> dict:
    r = requests.post(f"{SSO}/api/v1/auth/login", timeout=10,
                      json={"username": username, "password": password, "client": "native"})
    if r.status_code != 200:
        raise RuntimeError(f"{r.status_code} {r.json().get('error')}")
    return r.json()          # access_token, refresh_token, expires_in, user
```

BFF login on behalf of a browser (your app is a registered ServiceClient):

```bash
curl -sS https://sso.example.com/api/v1/auth/login -u 'llm-wiki:<client_secret>' \
  -H 'Content-Type: application/json' \
  -d '{"username":"thomas","password":"...","client":"native","client_ip":"203.0.113.7"}'
```

With Basic auth the `client_ip` is used for the per-IP throttle and the login log. A Basic header that is not an
active ServiceClient gives 401 `invalid_client`; a non-IP `client_ip` gives 400. Without Basic, `client_ip` is
ignored. Send Basic + `client_ip` on `/refresh` and `/logout` as well.

### 2.3 Refresh

Refresh shortly before `expires_in` runs out (e.g. 60 s before) or after a 401 from a service.

```bash
curl -sS https://sso.example.com/api/v1/auth/refresh -H 'Content-Type: application/json' \
  -d '{"refresh_token":"eyJ..."}'
```

Returns the same shape as login with a **new** refresh token: always replace the stored one. Re-using the old one
gives 401 `token_invalid`.

Browser (cookie mode, body `{}`; the browser sends the cookie and `Origin`):

```js
async function refresh() {
  const r = await fetch(`${SSO}/api/v1/auth/refresh`, {
    method: "POST", credentials: "include",
    headers: { "Content-Type": "application/json" }, body: "{}",
  });
  if (r.status === 401 || r.status === 403) { accessToken = null; return false; }  // log in again
  if (!r.ok) throw new Error(`refresh failed ${r.status}`);                          // 429/5xx: retry later
  const b = await r.json();
  accessToken = b.access_token; expiresAt = Date.now() + b.expires_in * 1000;
  return true;
}
```

Call `refresh()` on page load to restore a session silently. Two tabs refreshing at once: one wins, the other gets
401 (the SSO does not coordinate tabs). Serialise refreshes, e.g. with `navigator.locks.request("sso-refresh", …)`
or a `BroadcastChannel`.

Python:

```python
def refresh(rt: str) -> dict:
    r = requests.post(f"{SSO}/api/v1/auth/refresh", json={"refresh_token": rt}, timeout=10)
    if r.status_code in (401, 403):
        raise PermissionError("login required")
    r.raise_for_status()
    return r.json()          # store r["refresh_token"] immediately
```

### 2.4 Calling a service

```bash
curl -H "Authorization: Bearer $ACCESS" https://reporting.example.com/api/data
```

On 401 from a service: refresh once and retry once. On 403: the user lacks the app permission; do not retry.

### 2.5 Current user

`GET /api/v1/auth/me` with `Authorization: Bearer <access>` returns the `user` object, re-read from the database
(current groups and perms).

### 2.6 Logout

```bash
# this device
curl -sS -o /dev/null -w '%{http_code}\n' https://sso.example.com/api/v1/auth/logout \
  -H 'Content-Type: application/json' -d '{"refresh_token":"eyJ..."}'        # 204
# everywhere
curl -sS -X POST https://sso.example.com/api/v1/auth/logout-all -H "Authorization: Bearer $ACCESS"   # 204
```

Browser: `fetch(SSO + "/api/v1/auth/logout", {method:"POST", credentials:"include", headers:{"Content-Type":
"application/json"}, body:"{}"})`; the cookie is cleared. Then drop the in-memory access token. Since v1.3e logout
ends the whole session: its access tokens fail at once at `/me` and introspect (local JWKS verifiers still accept
them until `exp`, ≤ 15 min), and services stop the long-running jobs started from this session
([DESIGN-v1.3e](DESIGN-v1.3e-session-bound-jobs.md)). `logout-all` and a password change do the same for every
session of the user.

**Long-running jobs (v1.3e):** jobs you start (strategies, subscriptions, scheduled work) run only while the
session that started them is alive. Keep the app signed in and refreshing (at least once per refresh lifetime,
default 7 days); logging out, logging out everywhere or changing the password stops them.

**Log out but keep the jobs (v1.3f):** send `"keep_jobs": true` with the logout (`{"refresh_token": …,
"keep_jobs": true}`, or `{"keep_jobs": true}` in cookie mode). The session still ends exactly as above, but services
*detach* the jobs started from it instead of stopping them; the jobs then run until logout-all, a password change,
an admin revocation, suspension or deletion. Offer it as an explicit choice ("Log out and keep my jobs running").
The jobs belong to the user, not to the session: after the next login the app lists them again and the user can
stop them or attach them to the new session (how services do this: §3.6).

### 2.7 Error handling and retry

| Status | `error` | Client action |
|---|---|---|
| 400 | `invalid_request` | fix the request, do not retry |
| 401 | `invalid_credentials` | show "wrong username or password" |
| 401 | `token_invalid` | refresh once; if refresh also fails, log in again |
| 401 | `invalid_client` | BFF misconfiguration (client id/secret) |
| 403 | `account_inactive` | account suspended; log out, show message |
| 403 | `origin_not_allowed` | SPA origin not in `SSO_CORS_ALLOWED_ORIGINS` (configuration) |
| 429 | `rate_limited` | wait `Retry-After` seconds; never retry login in a loop |
| 5xx / timeout | `server_error` or none | retry idempotent calls with exponential backoff + jitter (1, 2, 4 … max 60 s); keep the user's current access token until it expires |

Do not retry `/refresh` blindly after a timeout: the SSO may have rotated the token. Retry once with the same token;
if that gives 401, log in again.

```python
import random, time
def with_backoff(call, tries=5):
    for i in range(tries):
        try:
            r = call()
        except requests.ConnectionError:
            r = None
        if r is not None and r.status_code == 429:
            time.sleep(int(r.headers.get("Retry-After", "1"))); continue
        if r is not None and r.status_code < 500:
            return r
        time.sleep(min(60, 2 ** i) + random.random())
    raise RuntimeError("SSO unavailable")
```

## 3. Service developers

> **v1.2b — Python library (implemented, `clients/python/`, version 0.1.0).** Python services should use the
> `sso-client` package (`import sso_client`),
> which derives the client IP from the socket peer and trusted proxies, and wraps introspection, caching and
> permission checks (`@require_permission`). See [SSO-CLIENT-LIBRARY-DESIGN.md](SSO-CLIENT-LIBRARY-DESIGN.md) and
> [client-IP rules](DESIGN-v1.2-requirements.md#45-how-the-client-ip-is-determined). The raw HTTP API below
> stays the contract for non-Python services. Library decisions: package `sso-client` (import `sso_client`;
> `nm-sso-client` kept as an alternative name), source in `clients/python/` of this repo, installed with `pip`
> from git; fail-closed 503 when the SSO is unreachable; caches only `active:true` answers for 30 s; uses httpx.
> Install: `pip install "sso-client[fastapi] @ git+https://github.com/Neural-Matrix-LLC/SSO-server.git@<tag or branch>#subdirectory=clients/python"`;
> usage in [clients/python/README.md](../clients/python/README.md).

### 3.1 Register your service

Ask an SSO admin to run (or do it in the SSO admin UI at `/<SSO_ADMIN_UI_PATH>services/new/`, or in
Django admin at `/<SSO_ADMIN_PATH>`):

```bash
python manage.py register_service reporting --name "Reporting" --app app2 \
    --app-name "Can use app2 (reporting)"      # creates application.app2 if missing; prints client_secret once
```

(v1.2a. Equivalent two-step form: `create_app_permission app2 "…"` then `create_service_client reporting
--name "Reporting" --app app2`. In the admin: *Application permissions → Add*, then *Service clients → Add* with
"App codename" `app2`.) Then grant `application.app2` to users or groups in the admin (actions *Grant app
access…* on the user or group list). Codenames match `^[a-z][a-z0-9_]{1,62}$`.
You receive: issuer, JWKS URL (`<issuer>/.well-known/jwks.json`), audience (`myfin-services` unless configured
otherwise; one token is valid for all services), `client_id` / `client_secret`, and your permission name.
`--notify-url` stores the HTTPS webhook endpoint (§10). Deliveries start after an operator creates a notify
secret (`rotate-notify-secret` or `manage.py rotate_notify_secret`) and the webhook worker is running.

### 3.2 Verify tokens locally (JWKS)

Do not copy `NAME.private.pem` or `NAME.public.pem` onto the service. Fetch the public keys from the JWKS URL. The private key never leaves the SSO server (§2.0).

Checklist:

1. `Authorization: Bearer <token>` present, else 401.
2. Unverified header: `alg == "RS256"` and `kid` present.
3. Key by `kid` from a cached JWKS (cache 1 h; refetch on unknown `kid` at most once per 60 s; keep old keys if the
   fetch fails).
4. Verify signature, `iss`, `aud`, `exp` with 30 s leeway; require `exp, iat, sub, iss, aud`.
5. `token_type == "access"` (refresh tokens are also signed and carry `aud`).
6. Authorise: `"application.<app>" in perms`, else **403** (not 401).

Python (PyJWT ≥ 2.8, `pip install "pyjwt[crypto]"`):

```python
import jwt
from jwt import PyJWKClient

ISSUER = "https://sso.example.com"
AUDIENCE = "myfin-services"
REQUIRED = "application.app2"
jwks = PyJWKClient(f"{ISSUER}/.well-known/jwks.json", cache_keys=True, lifespan=3600)

class Unauthorized(Exception): pass
class Forbidden(Exception): pass

def verify(auth_header: str | None) -> dict:
    if not auth_header or not auth_header.startswith("Bearer "):
        raise Unauthorized("missing bearer")
    token = auth_header[7:]
    try:
        hdr = jwt.get_unverified_header(token)
        if hdr.get("alg") != "RS256" or not hdr.get("kid"):
            raise Unauthorized("bad header")
        key = jwks.get_signing_key(hdr["kid"]).key       # refetches on unknown kid
        claims = jwt.decode(token, key, algorithms=["RS256"], audience=AUDIENCE, issuer=ISSUER,
                            leeway=30, options={"require": ["exp", "iat", "sub", "iss", "aud"]})
    except jwt.PyJWTError as e:
        raise Unauthorized(str(e))
    if claims.get("token_type") != "access":
        raise Unauthorized("not an access token")
    if REQUIRED not in claims.get("perms", []):
        raise Forbidden("missing " + REQUIRED)
    return claims
```

A fuller reference with refetch rate limiting is `examples/verifier/sso_verifier.py` in this repo.

Node.js (`npm i jose`):

```js
import { createRemoteJWKSet, jwtVerify } from "jose";
const ISSUER = "https://sso.example.com";
const JWKS = createRemoteJWKSet(new URL(`${ISSUER}/.well-known/jwks.json`),
                                { cacheMaxAge: 3600_000, cooldownDuration: 60_000 });

export async function verify(authHeader, required = "application.app2") {
  if (!authHeader?.startsWith("Bearer ")) return { status: 401 };
  try {
    const { payload } = await jwtVerify(authHeader.slice(7), JWKS, {
      issuer: ISSUER, audience: "myfin-services", algorithms: ["RS256"], clockTolerance: 30,
      requiredClaims: ["exp", "iat", "sub"],
    });
    if (payload.token_type !== "access") return { status: 401 };
    if (!(payload.perms ?? []).includes(required)) return { status: 403 };
    return { status: 200, claims: payload };
  } catch { return { status: 401 }; }
}
```

401 responses should carry `WWW-Authenticate: Bearer realm="<your app>", error="invalid_token"`.

### 3.3 Introspection (revocation-aware)

Local verification cannot see logout, logout-all, suspension, password change or a permission removal before `exp`
(≤ 15 min). For sensitive operations call introspect:

```bash
curl -sS https://sso.example.com/api/v1/auth/introspect -u 'reporting:<client_secret>' \
  -H 'Content-Type: application/json' \
  -d '{"token":"eyJ...", "ip":"203.0.113.7", "require":"application.app2"}'
```

| Field | Type | Required | Notes |
|---|---|---|---|
| `token` | string ≤ 8192 | yes | the user's access token |
| `ip` | string | in `WARNING`/`ENFORCE` | end-user IP **as your service observed it** (socket peer + your trusted proxies, §4.5 of the design); normalised by the SSO (port, brackets, zone id stripped, `::ffff:a.b.c.d` → `a.b.c.d`). Missing or unparseable = mismatch for a bound token |
| `require` | string or list of strings | no | permission(s) to test; the response adds `allowed` (true only if **all** are held) |

```json
{"active": true, "sub": "42", "username": "thomas", "email": "thomas@example.com", "is_staff": false,
 "groups": ["trader"], "perms": ["application.app1", "application.app2"], "sid": "Yp3…",
 "ip_binding": "ENFORCE", "ip_match": true, "allowed": true,
 "token_type": "access", "iat": 1791800000, "exp": 1791800900, "iss": "https://sso.example.com",
 "aud": "myfin-services", "client_id": "reporting"}
```

- `{"active": false}` for invalid, expired, refresh, revoked tokens or inactive/missing users. Treat as 401.
- `perms`, `groups`, `email`, `is_staff` are **current** database values; `client_id` is **your** client id.
- 401 `invalid_client` = your credentials are wrong or the client is inactive.
- Responses are `Cache-Control: no-store`; you may cache an `active:true` answer briefly (≤ 30 s, never past
  `exp`, keyed by token hash **and** ip) yourself. Never cache `active:false`.
- **v1.2b IP binding** (`SSO_IP_BINDING_MODE`): `ip_binding` is the server mode; `ip_match` is `true`, `false`
  (only in `WARNING`: allowed, logged as `ip_mismatch`) or `null` (`NOIP`, or a token issued without `cip`).
  In `ENFORCE` a mismatch (or a missing `ip`) answers `{"active": false}` **and revokes the session**: the
  user's refresh fails too and they must log in again. Always send the original client IP, never your own.
- `sid` is the session id (opaque). `allowed` appears only when `require` was sent.
- Throttle: scope `introspect`, per ServiceClient (default `6000/min`, `SSO_THROTTLE_INTROSPECT`); 429
  `rate_limited` with `Retry-After`.

```python
def introspect(token: str, client_ip: str) -> dict:
    r = requests.post(f"{ISSUER}/api/v1/auth/introspect", auth=(CLIENT_ID, CLIENT_SECRET),
                      json={"token": token, "ip": client_ip}, timeout=5)
    r.raise_for_status()
    return r.json()
```

### 3.4 Key rotation and caching

- JWKS answers `Cache-Control: public, max-age=3600` and lists the signing key first plus older published keys.
- During rotation the SSO publishes the new and old public keys; an unknown `kid` means "refetch once" (rate
  limited), not "reject forever".
- If the JWKS fetch fails, keep using cached keys; only tokens with unknown `kid` fail (401).

### 3.5 Handling SSO errors in a service

| Situation | Service answer to its own caller |
|---|---|
| Token invalid / expired / `active:false` | 401 + `WWW-Authenticate: Bearer` |
| Permission missing | 403 |
| Introspect returns 429 | honour `Retry-After`; fall back to local JWKS result for non-sensitive calls |
| SSO down / timeout (JWKS or introspect) | cached JWKS keeps working; for introspect-required operations answer 503, do **not** accept unverified tokens |

### 3.6 Long-running jobs: bind, detach, re-attach (v1.3e / v1.3f)

For services that run work after the user's request returns (SGMCP strategies, FUND auto-trade, subscriptions,
scheduled tasks). Reference implementation: `sso/tests/dummy_job_service.py`; design:
[DESIGN-v1.3e](DESIGN-v1.3e-session-bound-jobs.md) §5 and §6.

**Key the job by user ID, not by session.** The owner of a job is the user (`owner_sub` = the `sub` from introspect).
The session (`sid`) is only what the job is currently *bound* to. Store per job:

| Column | Meaning |
|---|---|
| `owner_sub` | user ID; never changes. Every listing and every control check uses it |
| `owner_sid` | session the job is bound to (from introspect at start, or the session that re-attached it). Keep it while detached: the sweep checks it |
| `detached` | `true` after a keep-jobs logout: the job no longer depends on any session |
| `state`, `stop_reason` | e.g. `RUNNING`, `STOPPED (session_ended: logout)`, `STOPPED (user)`, `DELETED` |

Never store or refresh the user's tokens: the job runs under your service token (§3.1, v1.3a).

**Start.** Introspect the user's token (`ip`, `require` your app permission: SGMCP `application.sgmcp`, FUND
`application.fund`; then check finer rules on `perms`, §8.4). Refuse when `active` is false, `allowed`
is false or there is no `sid`. Save `owner_sub = sub`, `owner_sid = sid`, `detached = false`.

**React to the SSO** (webhooks §10 plus a 60 s sweep with `POST /api/v1/service/sessions/status` on
`(owner_sub, owner_sid)` of every running job, detached ones included, batches of 100):

| Signal | Bound job of that `sid` | Detached job |
|---|---|---|
| `token.revoked` with `sid`, no `keep_jobs` (logout, reuse, IP mismatch); sweep `logout`, `expired`, `refresh_reuse`, `ip_mismatch` | stop | (its `sid` already ended: no such event) |
| `token.revoked` with `sid` and `keep_jobs: true`; sweep `detached` | set `detached = true`, keep running, tell the user once | nothing (idempotent) |
| `token.revoked` **without** `sid` (logout-all, password change, admin, suspended); sweep `revoked` | stop all jobs of `sub` | stop |
| `user.suspended` / `user.deleted`; sweep `user_inactive` / `user_deleted` | stop **and delete** | stop and delete |

A service that ignores `keep_jobs` stops the jobs on a keep-jobs logout (the reason is still `logout`): safe, but the
user loses the feature. Dedupe webhooks on the event `id`; all handlers must be idempotent.

**When the user signs in again.** The new login has a new `sid`, but the jobs belong to the user, so the new
session takes control of them:

| Endpoint (your service) | Rule |
|---|---|
| `GET /jobs` | introspect the caller's token; return every job with `owner_sub = sub` (any session, detached ones included, with `detached` shown so the UI can say "running since your logout") |
| `POST /jobs/{id}/stop` | introspect; the job must have `owner_sub = sub`, else 404 (do not reveal other users' jobs); stop it |
| `POST /jobs/{id}/attach` | introspect; same owner check; set `owner_sid` = the caller's `sid`, `detached = false`. From now on the normal session rules apply: a plain logout of this session stops the job, a keep-jobs logout detaches it again |

Only a live session can control jobs: the logged-out session's access token is rejected by introspect (`active:
false`). Do not re-attach automatically on login: then a later plain logout would stop jobs the user meant to keep.
Offer "attach to this session" as a choice, or leave the jobs detached and just let the user stop them.

```python
def on_token_revoked(ev):                                    # webhook handler, after signature check + dedupe
    jobs = Job.running(owner_sub=ev["sub"])
    if "sid" not in ev:                                       # every session of the user ended
        return [j.stop(ev["reason"]) for j in jobs]
    for j in jobs:
        if j.owner_sid == ev["sid"]:
            j.detach() if ev.get("keep_jobs") is True else j.stop(ev["reason"])

def attach(user_token, ip, job_id):                           # POST /jobs/{id}/attach
    me = introspect(user_token, ip)                           # 401 if not active
    job = Job.get(job_id)
    if job is None or job.owner_sub != me["sub"] or job.state == "DELETED":
        raise NotFound()
    job.owner_sid, job.detached = me["sid"], False
```

**SGMCP / FUND mapping.** "Stop" = cancel open orders through the relay, leave broker positions untouched, keep
history (ECOSYSTEM §5.6, §5.7). Detached strategies keep trading under SGMCP's service identity; the FUND / SGMCP
logout dialog offers "Log out" and "Log out and keep my strategies running" (`logout({keepJobs: true})`), and the
strategy list after login shows detached strategies with Stop and "Attach to this session".

## 4. Endpoint reference

| Method | Path | Auth | Throttle |
|---|---|---|---|
| POST | `/api/v1/auth/login` | none, optional ServiceClient Basic | `login`, `login_user` |
| POST | `/api/v1/auth/refresh` | refresh token (body, or cookie + allowed `Origin`), optional Basic | `refresh` |
| POST | `/api/v1/auth/logout` | same as refresh | `refresh` |
| POST | `/api/v1/auth/logout-all` | Bearer access token | none |
| GET | `/api/v1/auth/me` | Bearer access token | none |
| POST | `/api/v1/auth/introspect` | ServiceClient Basic (required) | `introspect` (per client, v1.2b) |
| GET | `/.well-known/jwks.json` | none | none |
| GET | `/.well-known/openid-configuration` | none | none |
| GET | `/healthz` | none | none |
| POST | `/api/v1/auth/service-token` | ServiceClient Basic, or a device `client_assertion` | `service_token` (§8.2, §9) |
| GET | `/api/v1/service/users/inactive` | ServiceClient Basic or service token | none (§8.2) |
| POST | `/api/v1/service/sessions/status` | ServiceClient Basic or service token | none (§8.2, v1.3e) |
| GET, POST, DELETE | `/api/v1/devices[/{client_id}]` | service token + user token, or user token | none (§9) |
| various | `/api/v1/admin/*` | admin Bearer (+ `X-SSO-Reauth` for 🔒) | `admin`, `admin_reauth` (§8–10) |

### login — `POST /api/v1/auth/login`

| Field | Type | Required | Notes |
|---|---|---|---|
| `username` | string ≤ 254 | yes | or email |
| `password` | string ≤ 4096 | yes | |
| `client` | `browser` \| `native` | no | default `browser` |
| `client_ip` | IPv4/IPv6 | no | only with valid ServiceClient Basic |

200 token response (browser mode: no `refresh_token` in body, `Set-Cookie: sso_refresh=…; HttpOnly; Secure;
SameSite=Lax; Path=/api/v1/auth/; Max-Age=604800`). Errors: 400 `invalid_request`, 401 `invalid_credentials`,
401 `invalid_client`, 403 `account_inactive`, 415, 429 `rate_limited`. Responses: `Cache-Control: no-store`.

### refresh — `POST /api/v1/auth/refresh`

Native: `{"refresh_token": "<jwt>"}` (≤ 8192). Cookie: `{}` + cookie + allowed `Origin`. 200 like login, new
refresh token, same session id `sid` (v1.2a). Errors: 400, 401 `token_invalid` (missing, expired,
blacklisted/reused, wrong type, revoked, session revoked, lost race), 401 `invalid_client`, 403
`account_inactive` (user suspended; also for a refresh token that the suspension blacklisted), 403
`origin_not_allowed`, 429.

**IP binding (v1.2b).** In `WARNING`/`ENFORCE` the refresh token's `cip` is compared with the caller's client
IP (a ServiceClient BFF passes the browser's IP as `client_ip`, as on login and logout). `ENFORCE` + other IP:
401 `token_invalid` and the session is revoked; `WARNING`: allowed and logged. The new pair keeps the session's
original binding; a token issued under `NOIP` gets bound to the refreshing IP.

**Reuse (v1.2a).** Presenting a refresh token that was already used gets 401 `token_invalid`. If it was used
more than `SSO_REFRESH_REUSE_GRACE_SECONDS` (default 10) ago, the SSO treats it as stolen and **revokes the
whole session** (every token with that `sid`): the legitimate holder's newer refresh token and its access
tokens stop working too and the user must log in again. Within the grace window (two tabs refreshing at once,
a retry after a lost response) only the late request fails; the session survives. Clients should still
serialise refreshes (one in flight per session) and never retry a refresh with the old token after a
successful one.

### logout — `POST /api/v1/auth/logout`

Input as refresh, plus optional `keep_jobs` (v1.3f, JSON boolean, default `false`). 204 (token blacklisted, cookie
cleared; also cookie mode without a cookie). Since v1.3e the whole session (`sid`) ends: its access tokens are
rejected by `/me` and introspect, and `token.revoked {sub, sid, reason: "logout"}` is sent to subscribed services
(§10); services stop the session's jobs. With `keep_jobs: true` the session ends the same way, the event is
`token.revoked {sub, sid, reason: "logout", keep_jobs: true}` and services detach the jobs instead (session status
`detached`, §8.2). 400 `invalid_request` when `keep_jobs` is not `true`/`false` (nothing is consumed), 401
`token_invalid` for an invalid/already-used token (cookie still cleared), 401 `invalid_client`, 403
`origin_not_allowed`, 429.

### logout-all — `POST /api/v1/auth/logout-all`

Bearer. 204: blacklists all outstanding refresh tokens, sets the revocation time, clears the cookie. 401
`token_invalid`, 403 `account_inactive`.

### me — `GET /api/v1/auth/me`

Bearer. 200 `user` object from the database. 401 / 403 as logout-all; 401 also for a token of a revoked
session (v1.2a) or of a suspended user.

### introspect — `POST /api/v1/auth/introspect`

See §3.3. 400 `invalid_request` (no `token`, bad `require`), 401 `invalid_client` (`WWW-Authenticate: Basic
realm="sso-introspect"`), 429 `rate_limited`.

### jwks — `GET /.well-known/jwks.json`

`{"keys":[{"kty":"RSA","kid":"…","use":"sig","alg":"RS256","n":"…","e":"AQAB"}, …]}`, `max-age=3600`, CORS.

### discovery — `GET /.well-known/openid-configuration`

`{"issuer", "jwks_uri", "token_endpoint": "<issuer>/api/v1/auth/login", "id_token_signing_alg_values_supported":
["RS256"]}`. Not a full OIDC provider (no ID tokens, no `authorization_endpoint` until phase 5).

### healthz — `GET /healthz`

200 `{"status":"ok"}`; 200 `{"status":"ok","warning":"database migrations pending"}` when the SSO schema is older
than the code; 503 `{"error":"unhealthy","detail":"database"}`.

## 5. Token claims

| Claim | Access | Refresh |
|---|---|---|
| `token_type` | `access` | `refresh` |
| `sub` | user id (string) | same |
| `iat`, `exp`, `jti` | yes (exp +15 min) | yes (exp +7 days) |
| `iss` | issuer | same |
| `aud` | `SSO_AUDIENCE` (default `myfin-services`) | same |
| `username`, `email`, `is_staff` | yes | no |
| `groups` | sorted group names | no |
| `perms` | sorted `application.*` (explicit user + group grants; superusers only if `SSO_SUPERUSER_ALL_APPS=true`) | no |
| `cip` | v1.2b, only in `WARNING`/`ENFORCE`: base64url(HMAC-SHA256(`SSO_IP_BINDING_KEY`, client IP)); opaque, services cannot check it locally | same (refresh keeps the session's binding, no rebind) |
| `sid` | session id (v1.2a): one per login, unchanged by refresh | same |

Claims are a snapshot at issue time; changes reach new tokens at the next refresh. Tokens issued before v1.2a
have no `sid`; refreshing one starts a new session. Treat `sid` as opaque.

## 6. Error codes

| HTTP | `error` | Meaning |
|---|---|---|
| 400 | `invalid_request` | malformed body/fields, bad `client_ip`, disallowed Host |
| 401 | `invalid_credentials` | wrong username/password |
| 401 | `token_invalid` | token missing, bad, expired, wrong type, blacklisted, revoked (user or session) |
| 401 | `invalid_client` | ServiceClient Basic auth failed |
| 403 | `account_inactive` | user suspended (`is_active=false`) |
| 403 | `origin_not_allowed` | cookie mode without an allowed `Origin` |
| 403 | `forbidden` | generic |
| 404 | `not_found` | unknown URL |
| 405 | `method_not_allowed` | wrong method |
| 406 | `not_acceptable` | `Accept` excludes JSON |
| 415 | `unsupported_media_type` | body is not JSON |
| 429 | `rate_limited` | throttled, see `Retry-After` |
| 500 | `server_error` | unhandled error |
| 503 | `unhealthy` | `/healthz` only |

## 7. Feature history (v1.2–v1.3)

All rows are implemented. Agreed design (decisions of
2026-10-13): [DESIGN-v1.2-requirements.md](DESIGN-v1.2-requirements.md). Later ideas: [TODOS.md](../TODOS.md).

| Feature | Sketch |
|---|---|
| **Done in v1.2a** Suspend revokes immediately | `is_active=false` revokes all of the user's tokens (revocation marker + refresh blacklist); introspect `active:false`, refresh 403 `account_inactive`, `/me` 401. Unsuspending does not revive old tokens |
| **Done in v1.2a** `register_service`, admin actions, `sid`, refresh-reuse session revocation | see §3.1, §4 refresh, §5 |
| **Done in v1.2b** Client-IP binding | server setting `SSO_IP_BINDING_MODE=NOIP\|WARNING\|ENFORCE` (default `NOIP`). Access and refresh tokens carry `cip` = base64url(HMAC-SHA256(server secret, exact client IP)) and a session id `sid`. Services cannot check `cip` locally; they send the observed IP to introspect. `ENFORCE` + other IP: `active:false`, session revoked, client must log in again. `WARNING`: allowed and logged |
| **Done in v1.2b** Introspect / permission query | request `{"token", "ip", "require"?}`; response adds `ip_binding`, `ip_match` (`true`/`false`/`null`), `allowed`; `perms` are current DB values. One token (single `aud`) works for all services. Services may cache `active:true` ≤ 30 s keyed by (token hash, ip) |
| **Done in v1.3e** Session-bound long-running jobs | logout ends the whole session and emits `token.revoked {sub, sid, reason:"logout"}`; password change / logout-all emit `token.revoked` without `sid`; services stop the jobs of the ended session(s); `POST /api/v1/service/sessions/status` backstop sweep (§8.2). [DESIGN-v1.3e](DESIGN-v1.3e-session-bound-jobs.md) |
| **Done in v1.3f** Log out, keep the jobs | `POST /auth/logout {"keep_jobs": true}`: the session ends as usual, `token.revoked` carries `keep_jobs: true`, sessions status answers `detached`; services keep the jobs running, detached from the session, until logout-all / password change / admin / suspend / delete. [DESIGN-v1.3e §6](DESIGN-v1.3e-session-bound-jobs.md) |
| **Done in v1.3c** Signed webhooks to services (§10) | `ServiceClient.notify_url`; `X-SSO-Event-Id`, `X-SSO-Timestamp`, `X-SSO-Signature: v1=HMAC-SHA256(notify_secret, ts + "." + body)`; at-least-once, retries with backoff for 24 h; events `token.revoked`, `user.suspended`, `user.reactivated`, `user.deleted`, `permission.changed`, `keys.rotated`. Clients get no push: they learn of expiry/revocation by rejection (401) |

Not planned: per-service audience, DPoP, SSE/WebSocket client push (see TODOS.md). Sign-up and password
change/reset are future items in TODOS.md.

## 8. Admin REST API (v1.3a)

**Status:** implemented (v1.3a). Design and rationale:
[DESIGN-v1.3a-admin-api.md](DESIGN-v1.3a-admin-api.md). Django admin stays as the break-glass tool.

### 8.1 Basics

- Base path `/api/v1/admin`. JSON in and out; errors `{"error","detail"}` (§6 plus §8.6).
- **Auth:** `Authorization: Bearer <user access token>` of an **active staff** (`is_staff`) user who holds
  `application.sso_admin` (direct or via a group) or is a superuser, checked in the DB on every call. IP binding applies like `/me`.
  Service tokens are rejected (`401 token_invalid`). Exception: an application's own ServiceClient (HTTP Basic) may
  call `PUT /apps/{its app_codename}/permissions`.
- **Step-up** 🔒: send `X-SSO-Reauth: <reauth_token>` from `POST /reauth`; missing/expired → `401 reauth_required`.
  The token is valid 300 s for the same user, session (`sid`) and client IP, and can be reused inside that window.
- **Lists:** `?page=1&page_size=50` (max 200) → `{"count","page","page_size","results":[…]}`.
- **Tracing:** send `X-Request-ID` (optional); every response echoes it and every audit row stores it.
- **Rate limits:** `admin` 120/min per user; `admin_reauth` 5/min per user.

```mermaid
sequenceDiagram
  autonumber
  participant C as Admin client
  participant S as SSO
  C->>S: POST /api/v1/auth/login (native) -> access_token
  C->>S: GET /api/v1/admin/users (Bearer)
  S-->>C: 200 list
  C->>S: DELETE /api/v1/admin/users/42 (Bearer)
  S-->>C: 401 reauth_required
  C->>S: POST /api/v1/admin/reauth {password} (Bearer)
  S-->>C: 200 {reauth_token, expires_in:300}
  C->>S: DELETE /api/v1/admin/users/42 (Bearer, X-SSO-Reauth)
  S-->>C: 204
```

Example:

```bash
SSO=https://sso.example.com
AT=$(curl -s $SSO/api/v1/auth/login -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":"…","client":"native"}' | jq -r .access_token)
RT=$(curl -s $SSO/api/v1/admin/reauth -H "Authorization: Bearer $AT" -H 'Content-Type: application/json' \
  -d '{"password":"…"}' | jq -r .reauth_token)
curl -s -X POST $SSO/api/v1/admin/users/42/suspend -H "Authorization: Bearer $AT" -H "X-SSO-Reauth: $RT" \
  -H 'Content-Type: application/json' -d '{}'
```

### 8.2 Endpoints

| Method + path | Body / query | Success | Notes |
|---|---|---|---|
| `POST /reauth` | `{"password"}` | 200 `{"reauth_token","expires_in"}` | wrong password 401 `invalid_credentials` |
| `GET /users` | `q`, `active`, `group`, `page`, `page_size` | 200 list of user | `q` matches username, email, first/last name |
| `POST /users` | `{"username", "email"?, "first_name"?, "last_name"?, "password"?, "is_active"?, "groups"?}` | 201 user | no password → unusable password (cannot log in until set) |
| `GET /users/{id}` | | 200 user | |
| `PATCH /users/{id}` | `{"email"?, "first_name"?, "last_name"?}` | 200 user | username, staff and superuser flags are not editable here |
| 🔒 `DELETE /users/{id}` | | 204 | not yourself; not the last admin. Trade history lives in FUND/SGMCP and is never deleted by this |
| 🔒 `POST /users/{id}/suspend` | | 200 user | `is_active=false`, every token and session revoked at once |
| `POST /users/{id}/unsuspend` | | 200 user | old tokens stay dead; the user logs in again |
| `POST /users/{id}/logout-all` | | 204 | revokes all tokens of that user |
| 🔒 `POST /users/{id}/set-password` | `{"password"}` | 204 | Django password validators; revokes all tokens |
| `GET /users/{id}/permissions` | | 200 `{"direct","via_groups","effective"}` | `application.*` only |
| `POST /users/{id}/permissions/{codename}` | | 204 | 🔒 for `sso_admin` |
| `DELETE /users/{id}/permissions/{codename}` | | 204 | 🔒 for `sso_admin`; not your own `sso_admin`; not the last admin |
| `PUT /users/{id}/groups` | `{"groups":[names]}` | 200 user | unknown group 400 |
| `GET /groups` · `POST /groups` | `q` · `{"name"}` | 200 list · 201 group | |
| `GET /groups/{id}` · `PATCH /groups/{id}` | · `{"name"}` | 200 group | |
| 🔒 `DELETE /groups/{id}` | | 204 | last-admin check |
| `PUT /groups/{id}/members` | `{"user_ids":[…]}` | 200 group | 🔒 if the group holds `sso_admin` |
| `POST` / `DELETE /groups/{id}/permissions/{codename}` | | 204 | 🔒 for `sso_admin` |
| `GET /permissions` | `app`, `deprecated=true\|false` | 200 list of permission | |
| `POST /permissions` | `{"codename","name","description"?}` | 201 permission | codename `[a-z][a-z0-9_]{1,62}` |
| `GET /permissions/{codename}` · `PATCH` | · `{"name"?,"description"?}` | 200 permission | codename immutable |
| 🔒 `DELETE /permissions/{codename}` | `revoke_all=true` if still granted | 204 | code-defined (`app1`, `sso_admin`) 409 |
| `GET /services` · `POST /services` | · `{"client_id","name","app_codename"?,"notify_url"?,"perms"?}` | 200 list · 201 service + `client_secret` | secret shown **once** |
| `GET /services/{client_id}` · `PATCH` | · `{"name"?,"app_codename"?,"notify_url"?,"is_active"?,"perms"?}` | 200 service | 🔒 when `is_active:false` |
| 🔒 `DELETE /services/{client_id}` | | 204 | its service tokens become inactive at once |
| 🔒 `POST /services/{client_id}/rotate-secret` | | 200 `{"client_id","client_secret"}` | old secret and old service tokens dead at once |
| `GET /apps` · `GET /apps/{app}` | | 200 list · 200 app with permissions | |
| `PUT /apps/{app}/permissions` | import payload, `dry_run=true`, `force=true` | 200 import result | admin or the app's own ServiceClient (Basic) |
| `GET /audit` | `actor`, `action`, `target_type`, `target_id`, `since`, `channel` (v1.3d), `result`, `page` | 200 list (newest first) | read-only |

Service-side endpoints (not under `/admin`):

| Method + path | Auth | Request | Response |
|---|---|---|---|
| `POST /api/v1/auth/service-token` | Basic `client_id:client_secret` | `{"grant_type":"client_credentials"}` | 200 `{"access_token","token_type":"Bearer","expires_in":300}`; bad client 401 `invalid_client`; other grant 400 `unsupported_grant_type` |
| `GET /api/v1/service/users/inactive` | Basic ServiceClient or Bearer service token | `since` (ISO 8601, required) | 200 `{"users":[{"id","username","event","at"}],"next_since"}` (max 500, oldest first) |
| `POST /api/v1/service/sessions/status` (v1.3e) | Basic ServiceClient or Bearer service token | `{"sessions":[{"sub":"42","sid":"…"}]}` (1–100) | 200 `{"sessions":[{"sub","sid","active":true}` or `{…,"active":false,"reason"}]}` in request order; reasons `logout`, `detached` (v1.3f keep-jobs logout: keep the jobs running), `refresh_reuse`, `ip_mismatch`, `revoked` (logout-all, password change, admin; also after a keep-jobs logout), `expired`, `user_inactive`, `user_deleted`; 400 `invalid_request`. Backstop sweep for session-bound jobs ([DESIGN-v1.3e](DESIGN-v1.3e-session-bound-jobs.md)) |
| `POST /api/v1/auth/introspect` | Basic ServiceClient | `{"token"}` (service token) | 200 `{"active":true,"token_type":"service","sub":"svc:<id>","subject_client_id","app","perms","iat","exp", …}` or `{"active":false}` |

### 8.3 Shapes

```json
{"id": 42, "username": "amy", "email": "amy@x.org", "first_name": "Amy", "last_name": "Li", "is_active": true,
 "is_staff": false, "is_superuser": false, "groups": ["trader"], "perms": ["application.app1"],
 "last_login": "2026-10-15T08:00:00Z", "date_joined": "2026-01-02T00:00:00Z"}
```

| Resource | Fields |
|---|---|
| user | as above |
| group | `id`, `name`, `perms` (`application.*`), `members` (user ids) |
| permission | `codename`, `perm` (`application.<codename>`), `name`, `description`, `app_codename`, `deprecated`, `deprecated_at`, `code_defined`, `users`, `groups` |
| service | `client_id`, `name`, `app_codename`, `notify_url`, `is_active`, `perms`, `created`, `secret_rotated_at` (+ `client_secret` once on create/rotate) |
| app | `app_codename`, `name`, `description`, `version`, `updated`, `permissions` (on detail) |
| audit | `id`, `ts`, `actor_type`, `actor_id`, `actor_ip`, `action`, `target_type`, `target_id`, `before`, `after`, `request_id`, `result`, `stepup`, `channel` (v1.3d: `api`, `ui`, `django_admin`, `system`) |

### 8.4 Permission import

```bash
python scripts/sso_permissions_to_json.py path/to/sso_permissions.py > sgmcp.json   # never executes the file
curl -X PUT "$SSO/api/v1/admin/apps/sgmcp/permissions?dry_run=true" -H "Authorization: Bearer $AT" \
  -H 'Content-Type: application/json' -d @sgmcp.json
# CI of the app itself, with its own ServiceClient (app_codename=sgmcp):
curl -X PUT "$SSO/api/v1/admin/apps/sgmcp/permissions" -u "sgmcp:$SECRET" -H 'Content-Type: application/json' -d @sgmcp.json
```

Payload `{"app_name","description"?,"version","permissions":[{"codename","name","description"?}]}` → result
`{"app","version","dry_run","created","updated","unchanged","missing","deprecated"}`. Codenames must start with
`<app>_`. **Never deletes**: permissions missing from the file are marked deprecated and keep working. Older
`version` → 409 `version_conflict` unless `force=true`.

**Permissions are data, not SSO code.** An application's permissions are rows in the database: the import above,
`POST /permissions` (§8.2) or the admin UI add one, and it reaches `perms` at once. Adding a permission (a new broker,
a new feature) never needs an SSO code change, migration or release. The SSO does not know what a permission means;
only `application.sso_admin` (checked by the SSO itself) and the legacy `application.app1` are defined in SSO code.
Codenames are lowercase `[a-z][a-z0-9_]{1,62}` (no dots, no capitals) and, when imported, start with `<app>_`.

**Rules with "either one".** `require` on introspect means *all of*. When a rule says "either permission is enough",
`require` only the base permission and decide on `perms` in the service. SGMCP's set (decision 2026-11-04):

| Permission | Allows |
|---|---|
| `application.sgmcp` | use SGMCP at all (created by the import as "Can use Smart Gateway MCP") |
| `application.sgmcp_trade` / `application.sgmcp_live` | paper/sim / live trading on **every** broker |
| `application.sgmcp_ib_trade` / `application.sgmcp_ib_live` | IB paper / IB live |
| `application.sgmcp_webull_trade` / `application.sgmcp_webull_live` | Webull paper / Webull live |
| `application.sgmcp_futu_trade` / `application.sgmcp_futu_live` | Futu paper / Futu live |

```python
def may_trade(perms: set[str], broker: str, live: bool) -> bool:      # inside SGMCP
    kind = "live" if live else "trade"                                  # live and paper are separate grants
    return "application.sgmcp" in perms and (
        f"application.sgmcp_{kind}" in perms or f"application.sgmcp_{broker}_{kind}" in perms)
```

Live trading additionally needs SGMCP's own `SGMCP_ALLOW_LIVE=1` (server-wide switch). A new broker (e.g. Schwab)
is two lines in SGMCP's `sso_permissions.py` plus a re-import.

### 8.5 Service token claims

`iss`, `aud`, `exp` (+300 s), `iat`, `jti`, `token_type="service"`, `typ="service"`, `sub="svc:<client_id>"`,
`client_id`, `app`, `perms`, `rot` (secret generation; tokens from before a rotation are inactive). No `cip`, no `sid`, no refresh token; IP binding never applies. Verify by JWKS
(check `token_type == "service"`) or by introspect (also catches deactivation and secret rotation).

### 8.6 Error codes added in v1.3a

| HTTP | `error` | Meaning |
|---|---|---|
| 400 | `unsupported_grant_type` | service-token with a `grant_type` other than `client_credentials` |
| 401 | `reauth_required` | step-up needed or the reauth token is missing, expired, or for another session/IP |
| 403 | `admin_forbidden` | caller is not an active SSO admin (or a ServiceClient outside its own app import) |
| 409 | `self_action_forbidden` | suspend/delete yourself, remove your own `sso_admin` |
| 409 | `last_admin` | the change would leave no active SSO admin |
| 409 | `conflict` | duplicate name/codename/client_id; code-defined permission; still granted without `revoke_all` |
| 409 | `version_conflict` | import `version` older than the stored one |

## 9. Devices and on-behalf-of (v1.3b)

Design: [DESIGN-v1.3b-devices-on-behalf-of.md](DESIGN-v1.3b-devices-on-behalf-of.md). Implemented (v1.3b).

| Method + path | Auth | Request | Response / errors |
|---|---|---|---|
| `POST /api/v1/devices` | `Authorization: Bearer <service token>` of a client with `can_register_devices`, plus `X-SSO-User-Token: <user access token>` and `X-SSO-Client-IP: <browser IP>` | `{"device_name", "public_key"}` (Ed25519 PEM or base64url raw 32 bytes) | 201 device + `token_endpoint`, `assertion_audience`; 400 bad key; 401 `invalid_client` (no service token) / `token_invalid` (user token missing, revoked, IP mismatch in ENFORCE); 403 `forbidden` (flag missing, user lacks `application.<registering app>`); 409 `conflict` (key already registered, more than `SSO_DEVICE_MAX_PER_USER`) |
| `GET /api/v1/devices` | Bearer user token | | 200 `{"results":[device]}` (own) |
| `DELETE /api/v1/devices/{client_id}` | Bearer user token (owner) | | 204, 404 |
| `POST /api/v1/auth/service-token` (device) | none (the assertion authenticates) | `{"grant_type":"client_credentials","client_assertion_type":"urn:ietf:params:oauth:client-assertion-type:jwt-bearer","client_assertion":"<EdDSA JWT>"}` | 200 device token (300 s); 401 `invalid_client` for any assertion problem or replay; 503 if the replay cache is down |
| `POST /api/v1/auth/introspect` | Basic | adds `"actor_token": "<caller's service token>"` | adds `act {sub, client_id}`, `delegation_allowed`; invalid actor → `{"active":false}`; `allowed` is false when delegation is not allowed. Device token → `typ:"device"`, `owner`, `owner_active` |
| `GET /api/v1/admin/devices?owner=` | admin | | list |
| 🔒 `DELETE /api/v1/admin/devices/{client_id}` | admin + step-up | | 204 |
| `PATCH /api/v1/admin/services/{client_id}` | admin | `can_delegate`, `can_register_devices` (🔒 to turn on) | service |

Client assertion claims: `iss = sub = <device client_id>`, `aud = <issuer>/api/v1/auth/service-token`, `iat`,
`exp` (≤ `iat` + 300), unique `jti`; header `alg: EdDSA`. Device token claims: `token_type="service"`,
`typ="device"`, `sub="dev:<client_id>"`, `client_id`, `owner`, `app`, `perms: []`, `rot`; no `cip`, no `sid`.
Owner suspended → devices deactivated at once (and stay inactive after unsuspend); owner deleted → devices deleted.

Device resource: `client_id`, `kind`, `device_name`, `owner`, `app_codename`, `is_active`, `created`, `last_used`,
`public_key_fingerprint`.

On behalf of a user (sso-client 0.2 does this for you):

```bash
curl -s $SVC_B/api/thing -H "Authorization: Bearer $SERVICE_TOKEN_OF_A" \
  -H "X-SSO-User-Token: $USER_TOKEN" -H "X-SSO-Client-IP: 203.0.113.7"
```

## 10. Signed webhooks (v1.3c)

Design: [DESIGN-v1.3c-webhooks.md](DESIGN-v1.3c-webhooks.md). Implemented (v1.3c). The compose service
`webhooks` runs `manage.py run_webhook_worker`.

| Method + path | Auth | Request | Response / errors |
|---|---|---|---|
| 🔒 `POST /api/v1/admin/services/{client_id}/rotate-notify-secret` | admin + step-up | | 200 `{"client_id","notify_secret"}` (shown once); 400 for a device; 401 `reauth_required` |
| `PATCH /api/v1/admin/services/{client_id}` | admin | `notify_events`: list of event types, `[]` = all | service, now with `notify_events`, `has_notify_secret`; 400 unknown type |
| `GET /api/v1/admin/webhooks/events` | admin | `type`, `since` (ISO 8601), `page`, `page_size` | `{id, type, time, data}`, newest first |
| `GET /api/v1/admin/webhooks/deliveries` | admin | `status` (`pending`, `sending`, `delivered`, `failed`, `skipped`), `client_id`, `event` | `{id, event_id, event_type, client_id, status, attempts, next_attempt_at, last_status, last_error, delivered_at}` |
| `POST /api/v1/admin/webhooks/deliveries/{id}/redeliver` | admin | | delivery with `status:"pending"`, `attempts:0`; the 24 h window restarts; 404 |
| `manage.py rotate_notify_secret <client_id>` | operator | | prints the new secret once |

Events: `user.suspended {sub}`, `user.reactivated {sub}`, `user.deleted {sub, username}`,
`token.revoked {sub, reason[, sid]}` (reasons `logout_all`, `password_change`, `suspended`, `admin`, `inactive`,
`revoked`; with `sid`: `logout` (v1.3e; plus `keep_jobs: true` when the user chose to keep the jobs, v1.3f),
`refresh_reuse`, `ip_mismatch`; one event per session end), `permission.changed` (direct grant `{sub, perm, granted}`,
group grant `{group, perm, granted}`, membership `{sub, group, granted}`, import `{app, created, updated, deprecated}`),
`keys.rotated {kids}`.

Request to the receiver:

```http
POST <notify_url>
Content-Type: application/json
X-SSO-Event-Id: 46
X-SSO-Event-Type: user.suspended
X-SSO-Timestamp: 1791800123
X-SSO-Signature: v1=<hex HMAC-SHA256(notify_secret, timestamp + "." + raw body)>

{"id":46,"sub":"42","time":"2026-10-15T09:15:23Z","type":"user.suspended"}
```

Receiver rules: verify on the raw bytes, accept a timestamp within ±300 s, answer 2xx within 5 s, dedupe on `id`
(at-least-once, unordered). Anything other than 2xx is retried with backoff `min(2^(n-1), 600)` s plus jitter for
24 h, then marked `failed`. Redirects are not followed. `sso_client.verify_webhook()` and `WebhookReceiver` do these
checks.

## 11. Admin web UI (v1.3d)

**Status:** implemented in v1.3d ([DESIGN-v1.3d-admin-ui.md](DESIGN-v1.3d-admin-ui.md)), app `adminui`. Decision 2026-10-15: the
admin UI is hosted by the SSO server (FUND has none).

- **No new JSON endpoints.** The UI is server-rendered HTML at `/<SSO_ADMIN_UI_PATH>` (default `/admin/`) and calls
  the same domain layer as §8-10 in-process. Automation keeps using `/api/v1/admin/*`; nothing in §8-10 changes.
- Not an API for programs: it uses a session cookie (`__Host-sso_admin_sid`) and CSRF tokens, answers HTML and
  redirects (Post/Redirect/Get), and is usually behind an nginx IP allow-list or a separate admin hostname.
- Who: active + `is_staff` + `application.sso_admin` (or superuser), checked on every request.
- Step-up: the same actions as §8 (🔒) require a password confirmation page; window `SSO_ADMIN_REAUTH_SECONDS`.
- Audit: rows in `sso_adminauditlog` get `channel = "ui"`; since v1.3d the audit row shape of
  `GET /api/v1/admin/audit` has a `channel` field (`"api"`, `"ui"`, `"django_admin"`, `"system"`) and an optional `?channel=` filter (plus `?result=`). The UI audit page can filter by channel and export CSV.

| Area | Routes (relative to `/<SSO_ADMIN_UI_PATH>`) |
|---|---|
| Session | `login/`, `logout/`, `logout-everywhere/`, `reauth/`, `reauth/drop/`, `me/` |
| Dashboard | `` |
| Users | `users/`, `users/new/`, `users/{id}/`, `users/{id}/suspend`, `…/unsuspend`, `…/logout-all`, `…/password`, `…/delete`, `…/permissions`, `…/groups`, `users/export.csv` |
| Groups | `groups/`, `groups/new/`, `groups/{id}/`, `…/members`, `…/permissions`, `…/delete` |
| Permissions | `permissions/`, `permissions/new/`, `permissions/{codename}/`, `…/delete` |
| Applications | `apps/`, `apps/{app}/`, `apps/import/`, `apps/import/apply` |
| Services | `services/`, `services/new/`, `services/{client_id}/`, `…/rotate-secret`, `…/rotate-notify-secret`, `…/delete` |
| Devices | `devices/`, `devices/{client_id}/`, `…/revoke` |
| Webhooks | `webhooks/`, `webhooks/deliveries/`, `webhooks/deliveries/{id}/redeliver` |
| Audit | `audit/`, `audit/{id}/`, `audit/export.csv` |

Full method / step-up / audit-action table: [DESIGN-v1.3d §10](DESIGN-v1.3d-admin-ui.md#10-routes-complete-reference).
