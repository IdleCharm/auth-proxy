export interface ValidateRedirectOptions {
  readonly allowedHosts: ReadonlySet<string>;
  readonly allowInsecureDev: boolean;
}

export function validateRedirectUrl(
  rawUrl: string | undefined,
  options: ValidateRedirectOptions,
): string | null {
  if (!rawUrl) {
    return null;
  }

  const trimmed = rawUrl.trim();
  if (trimmed.length === 0 || trimmed.startsWith('//')) {
    return null;
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return null;
  }

  const isAllowedProtocol =
    parsed.protocol === 'https:' || (options.allowInsecureDev && parsed.protocol === 'http:');
  if (!isAllowedProtocol) {
    return null;
  }

  if (parsed.username.length > 0 || parsed.password.length > 0) {
    return null;
  }

  const normalizedHost = parsed.hostname.toLowerCase();
  if (!options.allowedHosts.has(normalizedHost)) {
    return null;
  }

  return parsed.toString();
}
