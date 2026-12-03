import type { PolicyConfig } from '../config/schema.js';
import { Auth0Provider } from './providers/auth0.js';
import { OidcProvider, type OidcProviderOptions } from './providers/oidc.js';
import type { AuthProvider } from './types.js';

export class ProviderRegistry {
  private readonly providers = new Map<string, AuthProvider>();

  public constructor(policy: PolicyConfig, options: OidcProviderOptions = {}) {
    for (const [id, providerConfig] of Object.entries(policy.providers)) {
      if (providerConfig.type === 'auth0') {
        this.providers.set(id, new Auth0Provider(id, providerConfig, options));
      } else {
        this.providers.set(id, new OidcProvider(id, providerConfig, options));
      }
    }
  }

  public get(id: string): AuthProvider {
    const provider = this.providers.get(id);
    if (!provider) {
      throw new Error(`Unknown auth provider "${id}".`);
    }
    return provider;
  }

  public listIds(): string[] {
    return [...this.providers.keys()];
  }
}
