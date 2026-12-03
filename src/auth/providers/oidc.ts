import { createRemoteJWKSet, jwtVerify, type JWTVerifyGetKey, type JWTPayload } from 'jose';
import type { GenericOidcProviderConfig, Auth0ProviderConfig } from '../../config/schema.js';
import {
  MFA_PAPE_ACR_VALUE,
  type AuthProvider,
  type BuildAuthUrlParams,
  type ExchangeParams,
  type IdentityClaims,
} from '../types.js';

export interface OidcDiscoveryDocument {
  readonly issuer: string;
  readonly authorization_endpoint: string;
  readonly token_endpoint: string;
  readonly jwks_uri: string;
  readonly end_session_endpoint?: string;
}

interface TokenResponse {
  readonly id_token?: string;
  readonly access_token?: string;
  readonly token_type?: string;
  readonly error?: string;
  readonly error_description?: string;
}

export type OidcBaseConfig =
  Omit<GenericOidcProviderConfig, 'type'> | Omit<Auth0ProviderConfig, 'type'>;

export interface OidcProviderOptions {
  readonly fetchImpl?: typeof fetch;
  readonly jwksResolver?: (jwksUri: URL) => JWTVerifyGetKey;
}

export class OidcProvider implements AuthProvider {
  public readonly id: string;
  protected readonly config: OidcBaseConfig;
  private readonly fetchImpl: typeof fetch;
  private readonly jwksResolver: (jwksUri: URL) => JWTVerifyGetKey;
  private discoveryPromise: Promise<OidcDiscoveryDocument> | null = null;
  private jwks: JWTVerifyGetKey | null = null;

  public constructor(id: string, config: OidcBaseConfig, options: OidcProviderOptions = {}) {
    this.id = id;
    this.config = config;
    this.fetchImpl = options.fetchImpl ?? fetch;
    this.jwksResolver = options.jwksResolver ?? ((uri) => createRemoteJWKSet(uri));
  }

  public async buildAuthUrl(params: BuildAuthUrlParams): Promise<string> {
    const discovery = await this.getDiscovery();
    const url = new URL(discovery.authorization_endpoint);
    url.searchParams.set('response_type', 'code');
    url.searchParams.set('client_id', this.config.clientId);
    url.searchParams.set('redirect_uri', params.redirectUri);
    url.searchParams.set('scope', this.config.scopes.join(' '));
    url.searchParams.set('state', params.state);
    url.searchParams.set('nonce', params.nonce);
    url.searchParams.set('code_challenge', params.codeChallenge);
    url.searchParams.set('code_challenge_method', 'S256');

    if (params.requireMfa) {
      url.searchParams.set('acr_values', MFA_PAPE_ACR_VALUE);
      url.searchParams.set('max_age', '0');
    }

    if (this.config.audience) {
      url.searchParams.set('audience', this.config.audience);
    }

    for (const [key, value] of Object.entries(this.getExtraAuthParams(params))) {
      url.searchParams.set(key, value);
    }

    return url.toString();
  }

  public async exchangeAndVerify(params: ExchangeParams): Promise<IdentityClaims> {
    const discovery = await this.getDiscovery();
    const body = new URLSearchParams({
      grant_type: 'authorization_code',
      client_id: this.config.clientId,
      client_secret: this.config.clientSecret,
      code: params.code,
      redirect_uri: params.redirectUri,
      code_verifier: params.codeVerifier,
    });

    const response = await this.fetchImpl(discovery.token_endpoint, {
      method: 'POST',
      headers: {
        'content-type': 'application/x-www-form-urlencoded',
        accept: 'application/json',
      },
      body: body.toString(),
    });

    const tokenPayload = (await response.json()) as TokenResponse;
    if (!response.ok || !tokenPayload.id_token) {
      const detail =
        tokenPayload.error_description ?? tokenPayload.error ?? `HTTP ${response.status}`;
      throw new Error(`OIDC token exchange failed for provider "${this.id}": ${detail}`);
    }

    const jwks = await this.getJwks(discovery);
    const { payload } = await jwtVerify(tokenPayload.id_token, jwks, {
      issuer: discovery.issuer,
      audience: this.config.clientId,
      algorithms: this.config.allowedAlgs,
    });

    return this.extractClaims(payload, params.nonce);
  }

  public async buildLogoutUrl(postLogoutRedirectUri: string): Promise<string | null> {
    const discovery = await this.getDiscovery();
    if (!discovery.end_session_endpoint) {
      return null;
    }

    const url = new URL(discovery.end_session_endpoint);
    url.searchParams.set('client_id', this.config.clientId);
    url.searchParams.set('post_logout_redirect_uri', postLogoutRedirectUri);
    return url.toString();
  }

  protected getExtraAuthParams(_params: BuildAuthUrlParams): Record<string, string> {
    return {};
  }

  protected async getDiscovery(): Promise<OidcDiscoveryDocument> {
    this.discoveryPromise ??= this.fetchDiscovery();
    return this.discoveryPromise;
  }

  private async fetchDiscovery(): Promise<OidcDiscoveryDocument> {
    const normalizedIssuer = this.config.issuer.endsWith('/')
      ? this.config.issuer
      : `${this.config.issuer}/`;
    const discoveryUrl = new URL('.well-known/openid-configuration', normalizedIssuer);

    const response = await this.fetchImpl(discoveryUrl.toString(), {
      headers: { accept: 'application/json' },
    });

    if (!response.ok) {
      this.discoveryPromise = null;
      throw new Error(
        `Failed to fetch OIDC discovery document for "${this.id}" (HTTP ${response.status}).`,
      );
    }

    const doc = (await response.json()) as Partial<OidcDiscoveryDocument>;
    if (!doc.issuer || !doc.authorization_endpoint || !doc.token_endpoint || !doc.jwks_uri) {
      this.discoveryPromise = null;
      throw new Error(`OIDC discovery document for "${this.id}" is missing required endpoints.`);
    }

    return {
      issuer: doc.issuer,
      authorization_endpoint: doc.authorization_endpoint,
      token_endpoint: doc.token_endpoint,
      jwks_uri: doc.jwks_uri,
      ...(doc.end_session_endpoint ? { end_session_endpoint: doc.end_session_endpoint } : {}),
    };
  }

  private async getJwks(discovery: OidcDiscoveryDocument): Promise<JWTVerifyGetKey> {
    this.jwks ??= this.jwksResolver(new URL(discovery.jwks_uri));
    return Promise.resolve(this.jwks);
  }

  private extractClaims(payload: JWTPayload, expectedNonce: string): IdentityClaims {
    if (payload.nonce !== expectedNonce) {
      throw new Error('ID token nonce mismatch.');
    }

    if (typeof payload.sub !== 'string' || payload.sub.length === 0) {
      throw new Error('ID token is missing required "sub" claim.');
    }

    const email = typeof payload.email === 'string' ? payload.email : undefined;
    if (!email) {
      throw new Error('ID token is missing required "email" claim.');
    }

    const emailVerified = payload.email_verified === true;
    const name = typeof payload.name === 'string' ? payload.name : undefined;
    const acr = typeof payload.acr === 'string' ? payload.acr : undefined;

    const rawAmr = payload.amr;
    const amr = Array.isArray(rawAmr)
      ? rawAmr.filter((item): item is string => typeof item === 'string')
      : [];

    const rawGroups = payload[this.config.groupsClaim];
    const groups = Array.isArray(rawGroups)
      ? rawGroups.filter((item): item is string => typeof item === 'string')
      : [];

    return {
      sub: payload.sub,
      email,
      emailVerified,
      groups,
      amr,
      ...(name !== undefined ? { name } : {}),
      ...(acr !== undefined ? { acr } : {}),
    };
  }
}
