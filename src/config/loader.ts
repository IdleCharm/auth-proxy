import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { parse as parseYaml } from 'yaml';
import { PolicyFileSchema, type AppConfig, type PolicyConfig } from './schema.js';
import {
  assertResolvedSecret,
  isUnresolvedOpReference,
  resolveEnvPlaceholders,
  UnresolvedSecretError,
} from './secrets.js';

const HEX_64_PATTERN = /^[0-9a-fA-F]{64}$/;

export function parseSessionKey(raw: string): Uint8Array {
  const trimmed = raw.trim();
  if (HEX_64_PATTERN.test(trimmed)) {
    return Uint8Array.from(Buffer.from(trimmed, 'hex'));
  }

  const fromBase64Url = Buffer.from(trimmed, 'base64url');
  if (fromBase64Url.length === 32) {
    return Uint8Array.from(fromBase64Url);
  }

  throw new Error(
    'AUTH_PROXY_SESSION_SECRET must be a 64-character hex string or a 32-byte base64url key.',
  );
}

function normalizeHostKeys(policy: PolicyConfig): PolicyConfig {
  const normalizedHosts: PolicyConfig['hosts'] = {};
  for (const [host, hostPolicy] of Object.entries(policy.hosts)) {
    normalizedHosts[host.toLowerCase()] = hostPolicy;
  }
  return {
    providers: policy.providers,
    hosts: normalizedHosts,
  };
}

function resolveAndGuardValues(
  obj: unknown,
  env: Readonly<Record<string, string | undefined>>,
  path = 'policy',
): unknown {
  if (typeof obj === 'string') {
    const resolved = resolveEnvPlaceholders(obj, env);
    if (isUnresolvedOpReference(resolved)) {
      throw new UnresolvedSecretError(
        path,
        `Configuration value at "${path}" contains an unresolved 1Password reference (op://). ` +
          'Reference it via an environment variable (${VAR_NAME}) and launch with op run.',
      );
    }
    return resolved;
  }

  if (Array.isArray(obj)) {
    return obj.map((item, index) => resolveAndGuardValues(item, env, `${path}[${index}]`));
  }

  if (obj !== null && typeof obj === 'object') {
    const result: Record<string, unknown> = {};
    for (const [key, value] of Object.entries(obj)) {
      result[key] = resolveAndGuardValues(value, env, `${path}.${key}`);
    }
    return result;
  }

  return obj;
}

export function loadPolicyFromString(
  yamlContent: string,
  env: Readonly<Record<string, string | undefined>>,
): PolicyConfig {
  const parsed: unknown = parseYaml(yamlContent);
  const resolved = resolveAndGuardValues(parsed, env);

  const validated = PolicyFileSchema.parse(resolved);
  return normalizeHostKeys(validated);
}

function readOptionalEnv(
  env: Readonly<Record<string, string | undefined>>,
  key: string,
): string | undefined {
  const value = env[key]?.trim();
  return value && value.length > 0 ? value : undefined;
}

export function loadConfig(
  env: Readonly<Record<string, string | undefined>> = process.env,
): AppConfig {
  const allowInsecureDev = env.ALLOW_INSECURE_DEV === 'true';
  const host = readOptionalEnv(env, 'AUTH_PROXY_HOST') ?? '127.0.0.1';
  const portRaw = readOptionalEnv(env, 'AUTH_PROXY_PORT') ?? '4180';
  const port = Number.parseInt(portRaw, 10);

  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error(`Invalid AUTH_PROXY_PORT: "${portRaw}".`);
  }

  const gateUrlRaw = readOptionalEnv(env, 'AUTH_PROXY_GATE_URL');
  if (!gateUrlRaw) {
    throw new Error('AUTH_PROXY_GATE_URL is required.');
  }

  const parsedGateUrl = new URL(gateUrlRaw);
  if (!allowInsecureDev && parsedGateUrl.protocol !== 'https:') {
    throw new Error('AUTH_PROXY_GATE_URL must use https: unless ALLOW_INSECURE_DEV=true.');
  }

  const cookieDomain = readOptionalEnv(env, 'AUTH_PROXY_COOKIE_DOMAIN');
  const cookieName = readOptionalEnv(env, 'AUTH_PROXY_COOKIE_NAME') ?? 'auth_proxy_session';
  const sessionTtlRaw = readOptionalEnv(env, 'AUTH_PROXY_SESSION_TTL_SECONDS') ?? '43200';
  const sessionTtlSeconds = Number.parseInt(sessionTtlRaw, 10);

  if (!Number.isInteger(sessionTtlSeconds) || sessionTtlSeconds < 60) {
    throw new Error('AUTH_PROXY_SESSION_TTL_SECONDS must be an integer >= 60.');
  }

  const sessionSecretRaw = assertResolvedSecret(
    'AUTH_PROXY_SESSION_SECRET',
    env.AUTH_PROXY_SESSION_SECRET,
  );
  const sessionKey = parseSessionKey(sessionSecretRaw);

  const policyPath = readOptionalEnv(env, 'AUTH_PROXY_POLICY_PATH') ?? './config/policy.local.yaml';
  const yamlContent = readFileSync(resolve(policyPath), 'utf8');
  const policy = loadPolicyFromString(yamlContent, env);

  return {
    host,
    port,
    gateUrl: parsedGateUrl.origin,
    cookieDomain,
    cookieName,
    sessionTtlSeconds,
    sessionKey,
    allowInsecureDev,
    policy,
  };
}
