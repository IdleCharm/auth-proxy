import { EncryptJWT, jwtDecrypt } from 'jose';
import type { IdentityClaims, SessionPayload } from './types.js';

const SESSION_ISSUER = 'auth-proxy';
const SESSION_AUDIENCE = 'auth-proxy:session';

export interface SessionManagerOptions {
  readonly sessionKey: Uint8Array;
  readonly cookieName: string;
  readonly cookieDomain?: string;
  readonly ttlSeconds: number;
  readonly secure: boolean;
}

export class SessionManager {
  public readonly cookieName: string;
  private readonly sessionKey: Uint8Array;
  private readonly cookieDomain: string | undefined;
  private readonly ttlSeconds: number;
  private readonly secure: boolean;

  public constructor(options: SessionManagerOptions) {
    if (options.sessionKey.length !== 32) {
      throw new Error('Session encryption key must be exactly 32 bytes.');
    }
    this.sessionKey = options.sessionKey;
    this.cookieName = options.cookieName;
    this.cookieDomain = options.cookieDomain;
    this.ttlSeconds = options.ttlSeconds;
    this.secure = options.secure;
  }

  public async seal(providerId: string, claims: IdentityClaims): Promise<string> {
    const nowSeconds = Math.floor(Date.now() / 1000);
    return new EncryptJWT({
      providerId,
      email: claims.email,
      emailVerified: claims.emailVerified,
      name: claims.name,
      groups: [...claims.groups],
      amr: [...claims.amr],
      acr: claims.acr,
    })
      .setProtectedHeader({ alg: 'dir', enc: 'A256GCM' })
      .setIssuer(SESSION_ISSUER)
      .setAudience(SESSION_AUDIENCE)
      .setSubject(claims.sub)
      .setIssuedAt(nowSeconds)
      .setExpirationTime(nowSeconds + this.ttlSeconds)
      .encrypt(this.sessionKey);
  }

  public async unseal(token: string): Promise<SessionPayload | null> {
    if (token.trim().length === 0) {
      return null;
    }

    try {
      const { payload } = await jwtDecrypt(token, this.sessionKey, {
        issuer: SESSION_ISSUER,
        audience: SESSION_AUDIENCE,
        keyManagementAlgorithms: ['dir'],
        contentEncryptionAlgorithms: ['A256GCM'],
      });

      if (
        typeof payload.sub !== 'string' ||
        typeof payload.providerId !== 'string' ||
        typeof payload.email !== 'string' ||
        typeof payload.emailVerified !== 'boolean' ||
        typeof payload.iat !== 'number' ||
        typeof payload.exp !== 'number'
      ) {
        return null;
      }

      const groups = Array.isArray(payload.groups)
        ? payload.groups.filter((item): item is string => typeof item === 'string')
        : [];
      const amr = Array.isArray(payload.amr)
        ? payload.amr.filter((item): item is string => typeof item === 'string')
        : [];

      const session: SessionPayload = {
        providerId: payload.providerId,
        sub: payload.sub,
        email: payload.email,
        emailVerified: payload.emailVerified,
        groups,
        amr,
        iat: payload.iat,
        exp: payload.exp,
        ...(typeof payload.name === 'string' ? { name: payload.name } : {}),
        ...(typeof payload.acr === 'string' ? { acr: payload.acr } : {}),
      };

      return session;
    } catch {
      return null;
    }
  }

  public buildSetCookieHeader(token: string): string {
    const parts = [
      `${this.cookieName}=${token}`,
      'Path=/',
      `Max-Age=${this.ttlSeconds}`,
      'HttpOnly',
      'SameSite=Lax',
    ];

    if (this.secure) {
      parts.push('Secure');
    }

    if (this.cookieDomain && !this.cookieName.startsWith('__Host-')) {
      parts.push(`Domain=${this.cookieDomain}`);
    }

    return parts.join('; ');
  }

  public buildClearCookieHeader(): string {
    const parts = [`${this.cookieName}=`, 'Path=/', 'Max-Age=0', 'HttpOnly', 'SameSite=Lax'];

    if (this.secure) {
      parts.push('Secure');
    }

    if (this.cookieDomain && !this.cookieName.startsWith('__Host-')) {
      parts.push(`Domain=${this.cookieDomain}`);
    }

    return parts.join('; ');
  }
}

export function extractCookieValue(cookieHeader: string | undefined, name: string): string | null {
  if (!cookieHeader) {
    return null;
  }

  for (const part of cookieHeader.split(';')) {
    const trimmed = part.trim();
    const eqIndex = trimmed.indexOf('=');
    if (eqIndex <= 0) {
      continue;
    }
    const key = trimmed.slice(0, eqIndex).trim();
    if (key === name) {
      return trimmed.slice(eqIndex + 1).trim();
    }
  }

  return null;
}
