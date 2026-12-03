# auth-proxy Documentation

This directory contains the architecture, integration, and operational documentation for `auth-proxy`.

## Documentation Map

- **Design & Architecture Overview** (this document)
- **[Caddy Integration Guide](caddy-integration.md)**: Caddyfile `forward_auth` snippet, header forwarding, and multi-vhost setup.
- **[Auth0 & MFA Setup Guide](auth0-mfa-setup.md)**: Configuring an Auth0 Regular Web Application, enabling TOTP/WebAuthn factors, Guardian policies vs. Post-Login Actions, and callback/logout URLs.

---

## System Architecture

`auth-proxy` is a dedicated authentication and authorization gate that works behind a reverse proxy supporting forward authentication (such as Caddy's `forward_auth` directive).

```mermaid
flowchart LR
    Client["Client (Browser / API / WS)"] --> Caddy["Caddy Edge Proxy (TLS, HTTP/2, WS)"]
    Caddy -- "GET /verify (X-Forwarded-*)" --> Gate["auth-proxy (127.0.0.1:4180)"]
    Gate -- "200 OK + X-Auth-* headers" --> Caddy
    Gate -- "302 Login / 401 / 403" --> Caddy
    Gate <--> IdP["OIDC Provider (Auth0 / Generic OIDC)"]
    Caddy -- "Proxied Request" --> Upstream["Protected Backend Service"]
```

### Separation of Concerns

| Responsibility                                     | Owner                           |
| -------------------------------------------------- | ------------------------------- |
| TLS termination, certificates, HTTP/2, HTTP/3      | Edge proxy (Caddy)              |
| WebSocket upgrades, SSE, media streaming           | Edge proxy (Caddy)              |
| OAuth2 / OIDC login, PKCE, JWKS token verification | `auth-proxy`                    |
| Encrypted session cookie issuance & validation     | `auth-proxy`                    |
| Per-host ACLs & enforced MFA verification          | `auth-proxy`                    |
| Trusted identity header emission (`X-Auth-*`)      | `auth-proxy` -> copied by Caddy |

---

## Request Lifecycle

### 1. Verification (`GET /verify`)

Caddy forwards incoming request metadata via standard headers:

- `X-Forwarded-Method`
- `X-Forwarded-Proto`
- `X-Forwarded-Host`
- `X-Forwarded-Uri`

`auth-proxy` evaluates the request in order:

1. **Host Policy Lookup**: Match `X-Forwarded-Host` against configured host policies. Unconfigured hosts are denied (`403 Forbidden`).
2. **Session Validation**: Decrypt and verify the JWE session cookie (`HttpOnly; Secure; SameSite=Lax`).
3. **MFA Enforcement**: If the host policy sets `requireMfa: true`, verify that the session's `amr` claim contains `"mfa"`.
4. **Access Control**: Check the authenticated identity against the host's `allowedEmails`, `allowedDomains`, and `allowedRoles`.
5. **Response**:
   - **Allowed**: Return `200 OK` with `X-Auth-User`, `X-Auth-Email`, `X-Auth-Role`, and any configured per-host upstream auth headers. Caddy copies these headers to the upstream request, overwriting any client-supplied values.
   - **Unauthenticated**:
     - Interactive browser (`GET`/`HEAD`, `Accept: text/html`, not a WebSocket upgrade): `302 Found` to `https://<gate-host>/login?rd=<encoded-original-url>`.
     - API, XHR, or WebSocket request: `401 Unauthorized` JSON error.
   - **Authenticated but missing MFA**:
     - Interactive browser: `302 Found` to `https://<gate-host>/step-up?rd=<encoded-original-url>`.
     - Non-browser client: `403 Forbidden` JSON error.
   - **Authenticated but failing ACL**: `403 Forbidden`.

### 2. Login, Step-Up, Callback, and Logout

- **`GET /login?rd=...`**: Validates `rd` against the configured host allowlist, resolves the host's configured auth provider, generates PKCE (`S256`), `state`, and `nonce`, stores them in the ephemeral server-side TTL store (5 minutes, single-use), and redirects to the IdP authorization URL.
- **`GET /step-up?rd=...`**: Same flow as `/login`, but requests MFA step-up (`acr_values=http://schemas.openid.net/pape/policies/2007/06/multi-factor` and `max_age=0`) so an existing non-MFA session cannot satisfy the challenge silently.
- **`GET /callback`**: Consumes and deletes the single-use `state` entry, exchanges the authorization code with the PKCE `code_verifier`, verifies the ID token signature against the provider's remote JWKS, validates `iss`, `aud`, `exp`, `nbf`, and `nonce`, extracts verified claims (`sub`, `email`, `email_verified`, `amr`, `acr`, `groups`/`roles`), seals the encrypted session cookie, and redirects to the validated `rd` URL.
- **`GET /logout`**: Clears the session cookie and, if supported by the provider (such as Auth0's `/v2/logout`), redirects to end the upstream IdP session.

---

## Pluggable Provider Model

Providers implement a minimal, strongly typed `AuthProvider` contract:

```ts
export interface IdentityClaims {
  sub: string;
  email: string;
  emailVerified: boolean;
  name?: string;
  groups: string[];
  amr: string[];
  acr?: string;
}

export interface AuthProvider {
  readonly id: string;
  buildAuthUrl(params: BuildAuthUrlParams): Promise<string>;
  exchangeAndVerify(params: ExchangeParams): Promise<IdentityClaims>;
  buildLogoutUrl?(postLogoutRedirectUri: string): Promise<string | null>;
}
```

- **`OidcProvider`**: Uses OIDC Discovery (`/.well-known/openid-configuration`), PKCE (`S256`), and `jose` remote JWKS verification. Covers most modern IdPs purely through configuration.
- **`Auth0Provider`**: Extends `OidcProvider` with Auth0-specific step-up MFA parameters, `/v2/logout`, and optional `connection` / `organization` routing to support multi-auth deployments via Auth0.
- **`ProviderRegistry`**: Loads multiple named providers from configuration so different protected hosts can bind to different providers or Auth0 connections.

---

## Security Controls Summary

1. **Strict `rd` Allowlist**: Prevents open redirects by allowing post-login redirects only to explicitly configured protected hostnames over HTTPS.
2. **Default-Deny Host ACLs**: Unlisted hosts are never authorized.
3. **Encrypted Session Cookies**: Sealed with `jose` JWE (`dir` + `A256GCM`), `HttpOnly`, `Secure`, `SameSite=Lax`, scoped to the configured cookie domain.
4. **Single-Use Server-Side OAuth State**: Prevents CSRF and authorization-code replay attacks with bounded, short-lived state entries.
5. **1Password `op://` Secret Resolution**: No plaintext secrets on disk or in version control; startup aborts if any secret variable still holds an unresolved `op://` URI.
6. **Spoofed Header Protection**: Rely on Caddy's `copy_headers` to overwrite identity headers on every verified request so clients cannot forge `X-Auth-*` headers.
7. **Automated Verification**: CI runs Prettier, ESLint, TypeScript strict checking, Vitest tests, `gitleaks` secret scanning, `pnpm audit`, and CodeQL.
