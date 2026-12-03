import { z } from 'zod';

const HOSTNAME_PATTERN =
  /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$/;

const BaseOidcProviderSchema = z.object({
  issuer: z.string().url(),
  clientId: z.string().min(1),
  clientSecret: z.string().min(1),
  scopes: z.array(z.string().min(1)).default(['openid', 'profile', 'email']),
  groupsClaim: z.string().min(1).default('groups'),
  allowedAlgs: z.array(z.string().min(1)).default(['RS256']),
  audience: z.string().min(1).optional(),
});

export const GenericOidcProviderSchema = BaseOidcProviderSchema.extend({
  type: z.literal('oidc'),
});

export const Auth0ProviderSchema = BaseOidcProviderSchema.extend({
  type: z.literal('auth0'),
  connection: z.string().min(1).optional(),
  organization: z.string().min(1).optional(),
  logoutReturnTo: z.string().url().optional(),
});

export const ProviderConfigSchema = z.discriminatedUnion('type', [
  GenericOidcProviderSchema,
  Auth0ProviderSchema,
]);

export const UpstreamAuthSchema = z.discriminatedUnion('type', [
  z.object({ type: z.literal('none') }),
  z.object({
    type: z.literal('header'),
    name: z
      .string()
      .min(1)
      .regex(
        /^[A-Za-z0-9-]+$/,
        'Header name must contain only alphanumeric characters and hyphens',
      ),
    value: z.string().min(1),
  }),
]);

export const HostPolicySchema = z.object({
  provider: z.string().min(1),
  requireMfa: z.boolean().default(false),
  allowedEmails: z.array(z.string().email()).optional(),
  allowedDomains: z.array(z.string().min(1)).optional(),
  allowedRoles: z.array(z.string().min(1)).optional(),
  defaultRole: z.string().min(1).default('user'),
  roleMappings: z.record(z.string().email(), z.string().min(1)).optional(),
  connection: z.string().min(1).optional(),
  organization: z.string().min(1).optional(),
  upstreamAuth: UpstreamAuthSchema.optional(),
});

export const PolicyFileSchema = z
  .object({
    providers: z.record(z.string().min(1), ProviderConfigSchema),
    hosts: z.record(z.string().min(1), HostPolicySchema),
  })
  .superRefine((data, ctx) => {
    const providerIds = new Set(Object.keys(data.providers));
    if (providerIds.size === 0) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['providers'],
        message: 'At least one auth provider must be configured.',
      });
    }

    const hostNames = Object.keys(data.hosts);
    if (hostNames.length === 0) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['hosts'],
        message: 'At least one protected host must be configured.',
      });
    }

    for (const [host, policy] of Object.entries(data.hosts)) {
      const normalized = host.toLowerCase();
      if (!HOSTNAME_PATTERN.test(normalized)) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['hosts', host],
          message: `Invalid hostname "${host}".`,
        });
      }

      if (!providerIds.has(policy.provider)) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['hosts', host, 'provider'],
          message: `Host "${host}" references unknown provider "${policy.provider}".`,
        });
      }
    }
  });

export type GenericOidcProviderConfig = z.infer<typeof GenericOidcProviderSchema>;
export type Auth0ProviderConfig = z.infer<typeof Auth0ProviderSchema>;
export type ProviderConfig = z.infer<typeof ProviderConfigSchema>;
export type UpstreamAuthConfig = z.infer<typeof UpstreamAuthSchema>;
export type HostPolicy = z.infer<typeof HostPolicySchema>;
export type PolicyConfig = z.infer<typeof PolicyFileSchema>;

export interface AppConfig {
  readonly host: string;
  readonly port: number;
  readonly gateUrl: string;
  readonly cookieDomain: string | undefined;
  readonly cookieName: string;
  readonly sessionTtlSeconds: number;
  readonly sessionKey: Uint8Array;
  readonly allowInsecureDev: boolean;
  readonly policy: PolicyConfig;
}
