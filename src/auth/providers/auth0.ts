import type { Auth0ProviderConfig } from '../../config/schema.js';
import type { BuildAuthUrlParams } from '../types.js';
import { OidcProvider, type OidcProviderOptions } from './oidc.js';

export class Auth0Provider extends OidcProvider {
  private readonly auth0Config: Auth0ProviderConfig;

  public constructor(id: string, config: Auth0ProviderConfig, options: OidcProviderOptions = {}) {
    super(id, config, options);
    this.auth0Config = config;
  }

  protected override getExtraAuthParams(params: BuildAuthUrlParams): Record<string, string> {
    const extra: Record<string, string> = {};

    const connection = params.connection ?? this.auth0Config.connection;
    if (connection) {
      extra.connection = connection;
    }

    const organization = params.organization ?? this.auth0Config.organization;
    if (organization) {
      extra.organization = organization;
    }

    return extra;
  }

  public override buildLogoutUrl(postLogoutRedirectUri: string): Promise<string | null> {
    const issuerUrl = new URL(this.auth0Config.issuer);
    const logoutUrl = new URL('/v2/logout', issuerUrl.origin);
    logoutUrl.searchParams.set('client_id', this.auth0Config.clientId);
    logoutUrl.searchParams.set(
      'returnTo',
      this.auth0Config.logoutReturnTo ?? postLogoutRedirectUri,
    );
    return Promise.resolve(logoutUrl.toString());
  }
}
