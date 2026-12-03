const OP_PREFIX = 'op://';

const SENSITIVE_HEADERS = new Set([
  'authorization',
  'cookie',
  'proxy-authorization',
  'set-cookie',
  'x-api-key',
]);

export class UnresolvedSecretError extends Error {
  public readonly variableName: string;

  public constructor(variableName: string, message: string) {
    super(message);
    this.name = 'UnresolvedSecretError';
    this.variableName = variableName;
  }
}

export function isUnresolvedOpReference(value: string): boolean {
  return value.trim().startsWith(OP_PREFIX);
}

export function assertResolvedSecret(name: string, value: string | undefined): string {
  if (value === undefined || value.trim().length === 0) {
    throw new UnresolvedSecretError(
      name,
      `Required secret environment variable "${name}" is missing or empty.`,
    );
  }

  if (isUnresolvedOpReference(value)) {
    throw new UnresolvedSecretError(
      name,
      `Environment variable "${name}" contains an unresolved 1Password reference (op://). ` +
        'Launch auth-proxy through 1Password CLI: op run --env-file=.env.local -- pnpm start',
    );
  }

  return value;
}

const ENV_PLACEHOLDER_PATTERN = /\$\{([A-Z0-9_]+)\}/g;

export function resolveEnvPlaceholders(
  input: string,
  env: Readonly<Record<string, string | undefined>>,
): string {
  return input.replace(ENV_PLACEHOLDER_PATTERN, (_match: string, varName: string) => {
    const raw = env[varName];
    return assertResolvedSecret(varName, raw);
  });
}

export function redactHeaders(
  headers: Readonly<Record<string, string | undefined>>,
): Record<string, string> {
  const sanitized: Record<string, string> = {};
  for (const [key, value] of Object.entries(headers)) {
    if (value === undefined) {
      continue;
    }
    sanitized[key] = SENSITIVE_HEADERS.has(key.toLowerCase()) ? '[REDACTED]' : value;
  }
  return sanitized;
}
