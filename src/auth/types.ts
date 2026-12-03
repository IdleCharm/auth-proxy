export const MFA_PAPE_ACR_VALUE = 'http://schemas.openid.net/pape/policies/2007/06/multi-factor';

export interface IdentityClaims {
  readonly sub: string;
  readonly email: string;
  readonly emailVerified: boolean;
  readonly name?: string;
  readonly groups: readonly string[];
  readonly amr: readonly string[];
  readonly acr?: string;
}

export interface SessionPayload extends IdentityClaims {
  readonly providerId: string;
  readonly iat: number;
  readonly exp: number;
}

export interface BuildAuthUrlParams {
  readonly state: string;
  readonly nonce: string;
  readonly codeChallenge: string;
  readonly redirectUri: string;
  readonly requireMfa: boolean;
  readonly connection?: string;
  readonly organization?: string;
}

export interface ExchangeParams {
  readonly code: string;
  readonly nonce: string;
  readonly codeVerifier: string;
  readonly redirectUri: string;
}

export interface AuthProvider {
  readonly id: string;
  buildAuthUrl(params: BuildAuthUrlParams): Promise<string>;
  exchangeAndVerify(params: ExchangeParams): Promise<IdentityClaims>;
  buildLogoutUrl(postLogoutRedirectUri: string): Promise<string | null>;
}
