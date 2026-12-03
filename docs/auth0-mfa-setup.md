# Auth0 & MFA Setup Guide

This guide explains how to configure an Auth0 tenant to work with `auth-proxy`, including two-layer enforced MFA and multi-auth options.

## 1. Create a Regular Web Application

In the Auth0 Dashboard (or via `auth0 apps create --type regular`):

1. Create an application of type **Regular Web Application** (server-side OAuth2/OIDC with client secret + PKCE).
2. Configure exact URLs (avoid wildcards):
   - **Allowed Callback URLs**: `https://gate.example.com/callback`
   - **Allowed Logout URLs**: `https://gate.example.com`
3. Store the **Client ID** and **Client Secret** in 1Password and reference them in `.env.local` using `op://Vault/Item/Field`.

## 2. Enable MFA Factors Before Enforcement

Always enable at least one MFA factor **before** enabling an enforcement policy, otherwise users will have no factor available to complete login. Prefer TOTP (authenticator app) or WebAuthn (passkey / security key) over SMS:

```bash
# Enable TOTP authenticator apps
auth0 guardian factors set otp --enabled

# Optional: enable WebAuthn security keys / passkeys
auth0 guardian factors set webauthn-roaming --enabled
```

## 3. Configure MFA Enforcement

Choose one of two Auth0 tenant enforcement strategies:

### Option A: Conditional Step-Up MFA via Post-Login Action (Recommended for Mixed Hosts)

When some hosts have `requireMfa: false` and sensitive hosts have `requireMfa: true`, leave the tenant-wide Guardian policy disabled and add a Post-Login Action that enforces MFA whenever `auth-proxy` requests the PAPE multi-factor `acr_values`:

```javascript
exports.onExecutePostLogin = async (event, api) => {
  const acrValues = event.transaction?.acr_values || [];
  const wantsMfa = acrValues.includes(
    'http://schemas.openid.net/pape/policies/2007/06/multi-factor',
  );

  if (wantsMfa) {
    api.multifactor.enable('any', { allowRememberBrowser: false });
  }
};
```

### Option B: Tenant-Wide MFA Policy

To require MFA for every login across all applications on the tenant:

```bash
auth0 guardian policies set --policy all-applications
```

## 4. Server-Side Verification in `auth-proxy`

Triggering `acr_values` alone is not enough to enforce MFA. For any host with `requireMfa: true` in `config/policy.local.yaml`, `auth-proxy`:

1. Sends `acr_values=http://schemas.openid.net/pape/policies/2007/06/multi-factor` and `max_age=0` on `/login` and `/step-up`.
2. Verifies the signed ID token via Auth0's remote JWKS endpoint using `jose`.
3. Checks that the verified `amr` claim includes `"mfa"` on both `/callback` and every `/verify` request.

## 5. Multi-Auth via Auth0

To support multiple authentication paths or tenants:

- Define multiple named entries under `providers:` in `config/policy.local.yaml` (for example, `auth0-personal` and `auth0-org`).
- Optionally set per-provider or per-host `connection` (for example, a specific database, social, or enterprise SAML/OIDC connection) or `organization` (Auth0 Organizations ID).
