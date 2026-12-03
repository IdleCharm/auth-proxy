# auth-proxy

[![CI](https://github.com/IdleCharm/auth-proxy/actions/workflows/ci.yml/badge.svg)](https://github.com/IdleCharm/auth-proxy/actions/workflows/ci.yml)
[![Security Scans](https://github.com/IdleCharm/auth-proxy/actions/workflows/security.yml/badge.svg)](https://github.com/IdleCharm/auth-proxy/actions/workflows/security.yml)
[![Release](https://github.com/IdleCharm/auth-proxy/actions/workflows/release.yml/badge.svg)](https://github.com/IdleCharm/auth-proxy/releases)

A lightweight, modular TypeScript `forward_auth` gateway designed to pair with reverse proxies like Caddy. It handles OAuth2/OIDC authentication, per-host access control lists (ACLs), and enforced multi-factor authentication (MFA), while delegating TLS termination, HTTP/2, WebSockets, and upstream proxying to your edge proxy.

## Why `forward_auth`?

Building a full reverse proxy means re-implementing TLS, HTTP/2, streaming, and WebSocket edge cases. Instead, `auth-proxy` stays small and auditable:

- **Edge proxy (Caddy)** handles TLS, routing, HTTP/2, WebSockets, and upstream connections.
- **`auth-proxy`** binds to loopback (`127.0.0.1:4180`), verifies requests on `GET /verify`, manages OIDC login/callback/logout flows, enforces per-host ACLs and MFA, and emits trusted identity headers.

```mermaid
sequenceDiagram
    participant Browser
    participant Caddy
    participant AuthProxy as auth-proxy (127.0.0.1:4180)
    participant IdP as OIDC Provider (e.g. Auth0)
    participant Upstream as Backend Service

    Browser->>Caddy: GET https://app.example.com/
    Caddy->>AuthProxy: GET /verify (X-Forwarded-*)
    alt Valid session, ACL, and MFA
        AuthProxy-->>Caddy: 200 OK (X-Auth-User, X-Auth-Email, X-Auth-Role)
        Caddy->>Upstream: Proxy request with verified headers
        Upstream-->>Browser: Response
    else Unauthenticated or MFA required
        AuthProxy-->>Caddy: 302 Redirect -> https://gate.example.com/login?rd=...
        Caddy-->>Browser: 302 Redirect
        Browser->>AuthProxy: GET /login -> Redirect to IdP (OIDC + PKCE)
        Browser->>IdP: Authenticate (+ MFA if required)
        IdP-->>Browser: Callback with code
        Browser->>AuthProxy: GET /callback (verifies JWKS, nonce, amr)
        AuthProxy-->>Browser: Set encrypted cookie + 302 to original URL
    end
```

## Key Features

- **Pluggable OAuth2 / OIDC Providers**: Generic OIDC Discovery + PKCE (`S256`) + `jose` JWKS verification works with Auth0, Google, Authentik, Okta, Keycloak, and other standard IdPs via configuration.
- **First-Class Auth0 Support**: Step-up MFA via PAPE `acr_values` and `max_age=0`, Auth0 `/v2/logout`, and per-host `connection` / `organization` support for multi-auth deployments.
- **Two-Layer Enforced MFA**: Per-host `requireMfa: true` triggers step-up authentication and strictly verifies the `amr` claim server-side on every request.
- **Per-Host ACLs (Default Deny)**: Explicitly configure allowed emails, domains, and roles per hostname. Unconfigured hosts are rejected with `403 Forbidden`.
- **Browser vs. API Awareness**: Redirects interactive browser `GET` requests to login/step-up, while returning clean `401` / `403` JSON responses for API, XHR, and WebSocket clients.
- **1Password `op://` Secret Hygiene**: Zero plaintext secrets in `.env` files or Git. Startup fails fast if any secret variable still contains an unresolved `op://` reference.
- **Small, Auditable Modules**: Strict TypeScript, Hono, `jose`, and Zod with Prettier, ESLint, Husky pre-commit hooks, Vitest coverage, and GitHub Actions CI + security scans.

## Secret Management with 1Password

Secrets are never committed or stored in plaintext `.env` files. Local templates use 1Password secret references (`op://Vault/Item/Field`) and inject resolved values into process memory at runtime:

```bash
op run --env-file=.env.local -- pnpm start
```

If the service is started without resolving `op://` references, it refuses to boot with a clear error message.

## Documentation

- [Documentation Index & Design Overview](docs/README.md)
- [Repository Conventions & Agent Guide](GEMINI.md)

## License

MIT
