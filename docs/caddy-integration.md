# Caddy Integration Guide

`auth-proxy` binds to loopback (`127.0.0.1:4180`) beside Caddy and responds to Caddy's `forward_auth` directive. Caddy handles TLS termination, HTTP/2, WebSockets, and upstream proxying.

## Basic Caddyfile Setup

Define a reusable `(auth_gate)` snippet, expose one public gateway hostname for login/callback/logout (`gate.example.com`), and import `(auth_gate)` into every protected virtual host:

```caddyfile
(auth_gate) {
    forward_auth 127.0.0.1:4180 {
        uri /verify
        copy_headers X-Auth-User X-Auth-Email X-Auth-Role
    }
}

gate.example.com {
    reverse_proxy 127.0.0.1:4180
}

app.example.com {
    import auth_gate
    reverse_proxy 127.0.0.1:8080
}

admin.example.com {
    import auth_gate
    reverse_proxy 127.0.0.1:9000
}
```

## Forwarding Optional Static Upstream Credentials

If a protected host configures `upstreamAuth` in `config/policy.local.yaml` (for example, injecting a static `Authorization` header for a legacy console), add that header to `copy_headers` for that host's `forward_auth` block:

```caddyfile
admin.example.com {
    forward_auth 127.0.0.1:4180 {
        uri /verify
        copy_headers X-Auth-User X-Auth-Email X-Auth-Role Authorization
    }
    reverse_proxy 127.0.0.1:9000
}
```

Because Caddy's `copy_headers` overwrites any incoming client header of the same name, clients cannot spoof `X-Auth-User`, `X-Auth-Email`, `X-Auth-Role`, or `Authorization`.

## Notes on WebSockets and Native Mobile Apps

- **Browser WebSockets**: Caddy forwards the initial HTTP upgrade handshake to `/verify`. If the browser holds a valid session cookie scoped to `.example.com`, `auth-proxy` returns `200 OK` and Caddy upgrades the WebSocket transparently. If unauthenticated, `auth-proxy` returns `401 Unauthorized` (never an HTML redirect).
- **Native mobile apps**: Applications that make background API or WebSocket calls without sharing browser cookies will receive `401 Unauthorized` behind `forward_auth`. Keep services that rely on native mobile app authentication outside `forward_auth` or restrict `forward_auth` to browser-facing routes.
