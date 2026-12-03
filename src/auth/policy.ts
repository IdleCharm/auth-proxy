import type { HostPolicy, PolicyConfig } from '../config/schema.js';
import type { SessionPayload } from './types.js';

export type PolicyDecision =
  | {
      readonly status: 'allow';
      readonly role: string;
      readonly headers: Readonly<Record<string, string>>;
    }
  | {
      readonly status: 'unauthenticated';
      readonly hostPolicy: HostPolicy;
    }
  | {
      readonly status: 'mfa_required';
      readonly hostPolicy: HostPolicy;
    }
  | {
      readonly status: 'forbidden';
      readonly reason: string;
    };

function normalizeHostname(rawHost: string): string {
  const trimmed = rawHost.trim().toLowerCase();
  const colonIndex = trimmed.indexOf(':');
  return colonIndex >= 0 ? trimmed.slice(0, colonIndex) : trimmed;
}

function extractEmailDomain(email: string): string | null {
  const atIndex = email.lastIndexOf('@');
  if (atIndex <= 0 || atIndex === email.length - 1) {
    return null;
  }
  return email.slice(atIndex + 1).toLowerCase();
}

function resolveUserRole(session: SessionPayload, hostPolicy: HostPolicy): string {
  const normalizedEmail = session.email.toLowerCase();
  if (hostPolicy.roleMappings) {
    for (const [mappedEmail, role] of Object.entries(hostPolicy.roleMappings)) {
      if (mappedEmail.toLowerCase() === normalizedEmail) {
        return role;
      }
    }
  }

  const firstGroup = session.groups[0];
  if (firstGroup !== undefined && firstGroup.length > 0) {
    return firstGroup;
  }

  return hostPolicy.defaultRole;
}

function matchesAcl(
  session: SessionPayload,
  hostPolicy: HostPolicy,
  resolvedRole: string,
): boolean {
  const hasRestrictions =
    (hostPolicy.allowedEmails !== undefined && hostPolicy.allowedEmails.length > 0) ||
    (hostPolicy.allowedDomains !== undefined && hostPolicy.allowedDomains.length > 0) ||
    (hostPolicy.allowedRoles !== undefined && hostPolicy.allowedRoles.length > 0);

  if (!hasRestrictions) {
    return true;
  }

  const normalizedEmail = session.email.toLowerCase();

  if (hostPolicy.allowedEmails) {
    const emailMatch = hostPolicy.allowedEmails.some(
      (allowed) => allowed.toLowerCase() === normalizedEmail,
    );
    if (emailMatch) {
      return true;
    }
  }

  if (hostPolicy.allowedDomains && session.emailVerified) {
    const domain = extractEmailDomain(normalizedEmail);
    if (domain !== null) {
      const domainMatch = hostPolicy.allowedDomains.some(
        (allowed) => allowed.toLowerCase() === domain,
      );
      if (domainMatch) {
        return true;
      }
    }
  }

  if (hostPolicy.allowedRoles) {
    const userRoles = new Set([resolvedRole, ...session.groups]);
    const roleMatch = hostPolicy.allowedRoles.some((allowed) => userRoles.has(allowed));
    if (roleMatch) {
      return true;
    }
  }

  return false;
}

export function evaluateHostAccess(
  forwardedHost: string | undefined,
  session: SessionPayload | null,
  policy: PolicyConfig,
): PolicyDecision {
  if (!forwardedHost?.trim()) {
    return { status: 'forbidden', reason: 'Missing X-Forwarded-Host header.' };
  }

  const normalizedHost = normalizeHostname(forwardedHost);
  const hostPolicy = policy.hosts[normalizedHost];
  if (!hostPolicy) {
    return { status: 'forbidden', reason: `Host "${normalizedHost}" is not configured.` };
  }

  if (session?.providerId !== hostPolicy.provider) {
    return { status: 'unauthenticated', hostPolicy };
  }

  if (hostPolicy.requireMfa && !session.amr.includes('mfa')) {
    return { status: 'mfa_required', hostPolicy };
  }

  const role = resolveUserRole(session, hostPolicy);
  if (!matchesAcl(session, hostPolicy, role)) {
    return { status: 'forbidden', reason: 'User is not authorized for this host.' };
  }

  const headers: Record<string, string> = {
    'X-Auth-User': session.sub,
    'X-Auth-Email': session.email,
    'X-Auth-Role': role,
  };

  if (hostPolicy.upstreamAuth?.type === 'header') {
    headers[hostPolicy.upstreamAuth.name] = hostPolicy.upstreamAuth.value;
  }

  return { status: 'allow', role, headers };
}
