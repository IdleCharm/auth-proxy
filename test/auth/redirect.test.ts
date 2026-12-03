import { describe, expect, it } from 'vitest';
import { validateRedirectUrl } from '../../src/auth/redirect.js';

describe('validateRedirectUrl', () => {
  const allowedHosts = new Set(['app.example.com', 'admin.example.com']);

  it('allows exact configured https hosts', () => {
    const result = validateRedirectUrl('https://app.example.com/dashboard?tab=1', {
      allowedHosts,
      allowInsecureDev: false,
    });
    expect(result).toBe('https://app.example.com/dashboard?tab=1');
  });

  it('blocks unconfigured hosts, protocol-relative URLs, javascript:, and credentials', () => {
    const cases = [
      undefined,
      '',
      '//app.example.com/path',
      'https://evil.example.com/',
      'https://app.example.com.evil.com/',
      'javascript:alert(1)',
      'https://user:pass@app.example.com/',
      'http://app.example.com/',
    ];

    for (const candidate of cases) {
      expect(validateRedirectUrl(candidate, { allowedHosts, allowInsecureDev: false })).toBeNull();
    }
  });

  it('allows http only when allowInsecureDev is enabled', () => {
    const result = validateRedirectUrl('http://app.example.com/dev', {
      allowedHosts,
      allowInsecureDev: true,
    });
    expect(result).toBe('http://app.example.com/dev');
  });
});
