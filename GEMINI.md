# GEMINI.md

Repository conventions, architecture boundaries, and security invariants for `auth-proxy`.

## Project Overview

`auth-proxy` is a lightweight, portfolio-grade TypeScript `forward_auth` gateway designed to sit beside Caddy (or another reverse proxy supporting forward auth). It handles OAuth2/OIDC login flows, encrypted session cookies, per-host ACLs, and enforced MFA, while leaving TLS termination, HTTP/2, WebSockets, and upstream proxying to the edge proxy.

- **Runtime**: Node.js 24 LTS (ESM) + TypeScript (strict mode) + `pnpm`
- **Core Libraries**: `hono`, `@hono/node-server`, `jose`, `zod`, `yaml`
- **Testing**: `vitest`
- **Quality Gates**: `prettier`, `eslint` (flat config + `typescript-eslint`), `husky`, `lint-staged`

## Architecture Boundaries

Keep modules small, focused, and single-responsibility:

- `src/config/`: Zod schemas (`schema.ts`), 1Password `op://` validation and log redaction (`secrets.ts`), and YAML/env loading (`loader.ts`).
- `src/auth/`: Core auth primitives (`pkce.ts`, `state-store.ts`, `session.ts`, `redirect.ts`, `policy.ts`, `registry.ts`) and pluggable providers (`providers/oidc.ts`, `providers/auth0.ts`).
- `src/routes/`: Thin HTTP handlers (`verify.ts`, `auth.ts`, `health.ts`) that delegate business logic to `src/auth/`.
- `src/app.ts` and `src/index.ts`: Hono app wiring, loopback server binding, and graceful shutdown.

Do **not** turn `auth-proxy` into a general-purpose reverse proxy or add TLS termination unless explicitly requested.

## Non-Negotiable Security Invariants

1. **Zero Secrets or Personal Data in Git**:
   - Never commit real domains, internal IP addresses, personal names, API keys, client secrets, or `.env` files.
   - Committed examples and tests must use generic placeholders (`example.com`, `gate.example.com`, `app.example.com`, `127.0.0.1:4180`, `op://Vault/Item/Field`).
   - All local secrets must be referenced via 1Password `op://` URIs and injected at runtime with `op run`. Startup must fail fast if an unresolved `op://` value reaches the config loader.
2. **Strict `rd` Redirect Allowlist**:
   - Post-login and step-up redirects (`rd`) must be parsed with `new URL(...)`, require `https:` (unless explicit local dev mode is enabled), reject embedded credentials and protocol-relative URLs, and match an exact configured host in the policy allowlist.
3. **Never Hand-Decode JWTs**:
   - Always verify OIDC ID tokens with `jose` (`createRemoteJWKSet` + `jwtVerify`), checking `iss`, `aud`, `exp`, `nbf`, `nonce`, and allowed signing algorithms.
4. **Two-Layer MFA Enforcement**:
   - When a host has `requireMfa: true`, trigger step-up with `acr_values=http://schemas.openid.net/pape/policies/2007/06/multi-factor` and `max_age=0`, AND verify `amr` includes `"mfa"` server-side on every `/verify` call.
5. **Default-Deny Host Policy**:
   - Any `X-Forwarded-Host` not explicitly configured in the policy file must return `403 Forbidden`.
6. **Ephemeral Single-Use OAuth State**:
   - Store `state`, `codeVerifier`, `nonce`, and `rd` server-side with a short TTL (5 minutes), bounded capacity, and delete-on-first-use semantics.
7. **Cookie & Log Hygiene**:
   - Session cookies must be JWE-encrypted (`dir` + `A256GCM`), `HttpOnly`, `Secure` (outside explicit local dev mode), and `SameSite=Lax`.
   - Never log cookies, `Authorization` headers, ID/access tokens, or secrets.

## Code Style & Quality Gates

- Keep files small, readable, and strongly typed (`noUncheckedIndexedAccess`, no `any`, explicit return types on exported functions).
- Formatting and linting must pass on both build and commit:
  - `pnpm run format:check` / `pnpm run format`
  - `pnpm run lint`
  - `pnpm run typecheck`
  - `pnpm test`
  - `pnpm run build` (runs format check, lint, and `tsc`)
- Pre-commit hook (`.husky/pre-commit`) runs `lint-staged` (Prettier + ESLint) and typecheck before every commit.
- Every new security control, provider behavior, or route edge case must include unit or integration tests in `test/`.
