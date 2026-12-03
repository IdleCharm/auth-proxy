import { createHash, randomBytes } from 'node:crypto';

export interface AuthTransactionParams {
  readonly state: string;
  readonly nonce: string;
  readonly codeVerifier: string;
  readonly codeChallenge: string;
}

export function generateRandomToken(byteLength = 32): string {
  return randomBytes(byteLength).toString('base64url');
}

export function computeCodeChallenge(codeVerifier: string): string {
  return createHash('sha256').update(codeVerifier).digest('base64url');
}

export function createAuthTransactionParams(): AuthTransactionParams {
  const codeVerifier = generateRandomToken(32);
  return {
    state: generateRandomToken(32),
    nonce: generateRandomToken(32),
    codeVerifier,
    codeChallenge: computeCodeChallenge(codeVerifier),
  };
}
