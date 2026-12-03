import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { loadPolicyFromString, parseSessionKey } from '../../src/config/loader.js';
import {
  assertResolvedSecret,
  redactHeaders,
  UnresolvedSecretError,
} from '../../src/config/secrets.js';

describe('secrets and config loader', () => {
  it('rejects unresolved 1Password op:// references in env variables', () => {
    expect(() =>
      assertResolvedSecret('AUTH0_CLIENT_SECRET', 'op://Homelab/auth0/client-secret'),
    ).toThrow(UnresolvedSecretError);
  });

  it('rejects unresolved 1Password op:// references directly inside YAML', () => {
    const yaml = `
providers:
  auth0:
    type: auth0
    issuer: https://tenant.example.com/
    clientId: client-123
    clientSecret: op://Homelab/auth0/client-secret
hosts:
  app.example.com:
    provider: auth0
`;
    expect(() => loadPolicyFromString(yaml, {})).toThrow(UnresolvedSecretError);
  });

  it('loads config/policy.example.yaml when env placeholders are resolved', () => {
    const exampleYaml = readFileSync(resolve('config/policy.example.yaml'), 'utf8');
    const policy = loadPolicyFromString(exampleYaml, {
      AUTH0_CLIENT_ID: 'client-id-placeholder',
      AUTH0_CLIENT_SECRET: 'client-secret-placeholder',
      UPSTREAM_APP_BASIC_AUTH: 'Basic dXNlcjpwYXNz',
    });

    expect(Object.keys(policy.providers)).toEqual(['auth0-primary']);
    expect(policy.hosts['admin.example.com']?.requireMfa).toBe(true);
    expect(policy.hosts['admin.example.com']?.upstreamAuth).toEqual({
      type: 'header',
      name: 'Authorization',
      value: 'Basic dXNlcjpwYXNz',
    });
  });

  it('rejects hosts referencing an unknown provider', () => {
    const yaml = `
providers:
  auth0:
    type: auth0
    issuer: https://tenant.example.com/
    clientId: id
    clientSecret: secret
hosts:
  app.example.com:
    provider: missing-provider
`;
    expect(() => loadPolicyFromString(yaml, {})).toThrow(/unknown provider/i);
  });

  it('parses 64-char hex and 32-byte base64url session keys', () => {
    const hexKey = '0123456789abcdef'.repeat(4);
    expect(parseSessionKey(hexKey)).toHaveLength(32);

    const b64Key = Buffer.alloc(32, 7).toString('base64url');
    expect(parseSessionKey(b64Key)).toHaveLength(32);

    expect(() => parseSessionKey('too-short')).toThrow();
  });

  it('redacts sensitive headers while keeping safe ones', () => {
    const redacted = redactHeaders({
      Authorization: 'Bearer secret-token',
      Cookie: 'auth_proxy_session=secret',
      'X-Forwarded-Host': 'app.example.com',
    });

    expect(redacted.Authorization).toBe('[REDACTED]');
    expect(redacted.Cookie).toBe('[REDACTED]');
    expect(redacted['X-Forwarded-Host']).toBe('app.example.com');
  });
});
