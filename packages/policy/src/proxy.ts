import type { OpenShellEnforcer } from './enforcer.js';
import type { HttpMethod, PolicyEvaluation } from './types.js';

export interface BrokeredProxyRequest {
  skillId: string;
  url: string;
  method: HttpMethod;
  secretAlias?: string;
  body?: unknown;
}

export interface BrokeredProxyDecision {
  allowed: boolean;
  egressEvaluation: PolicyEvaluation;
  secretEvaluation: PolicyEvaluation | null;
  /** Redacted headers safe for logs and flight-recorder receipts (never contains raw secret values). */
  redactedHeaders: Record<string, string>;
  /** Resolved headers are held strictly inside the broker proxy boundary and never exposed to skill callers. */
  injectedHeaderName: string | null;
  proxySocket: string;
}

/**
 * Secret-isolating broker proxy abstraction.
 * Skills only ever reference logical `broker://...` aliases. The broker checks
 * OpenShell egress allowlists BEFORE attaching credentials in-memory inside the
 * proxy boundary so compromised skills never see raw API keys.
 */
export class SecretBrokerProxy {
  private readonly vault = new Map<string, string>();
  private readonly enforcer: OpenShellEnforcer;

  constructor(enforcer: OpenShellEnforcer, initialSecrets?: Record<string, string>) {
    this.enforcer = enforcer;
    if (initialSecrets) {
      for (const [alias, value] of Object.entries(initialSecrets)) {
        this.registerSecret(alias, value);
      }
    }
  }

  registerSecret(alias: string, secretValue: string): void {
    if (!alias.startsWith('broker://')) {
      throw new Error(`Invalid secret alias "${alias}": must start with broker://`);
    }
    this.vault.set(alias, secretValue);
  }

  authorizeRequest(req: BrokeredProxyRequest): BrokeredProxyDecision {
    const policy = this.enforcer.getPolicy();
    const egressEvaluation = this.enforcer.evaluateEgress({
      skillId: req.skillId,
      url: req.url,
      method: req.method,
    });

    if (!egressEvaluation.allowed) {
      return {
        allowed: false,
        egressEvaluation,
        secretEvaluation: null,
        redactedHeaders: {},
        injectedHeaderName: null,
        proxySocket: policy.secrets.proxySocket,
      };
    }

    if (!req.secretAlias) {
      return {
        allowed: true,
        egressEvaluation,
        secretEvaluation: null,
        redactedHeaders: {},
        injectedHeaderName: null,
        proxySocket: policy.secrets.proxySocket,
      };
    }

    const secretEvaluation = this.enforcer.evaluateSecretAccess(req.skillId, req.secretAlias);
    if (!secretEvaluation.allowed) {
      return {
        allowed: false,
        egressEvaluation,
        secretEvaluation,
        redactedHeaders: {},
        injectedHeaderName: null,
        proxySocket: policy.secrets.proxySocket,
      };
    }

    const parsed = new URL(req.url);
    const aliasRule = policy.secrets.allowedAliases.find((a) => a.alias === req.secretAlias);
    if (
      !aliasRule ||
      aliasRule.targetHost.toLowerCase() !== parsed.hostname.toLowerCase() ||
      !aliasRule.allowedMethods.includes(req.method)
    ) {
      return {
        allowed: false,
        egressEvaluation,
        secretEvaluation: {
          ...secretEvaluation,
          allowed: false,
          action: 'deny',
          reason: `Alias "${req.secretAlias}" cannot be injected for ${req.method} ${parsed.hostname}`,
        },
        redactedHeaders: {},
        injectedHeaderName: null,
        proxySocket: policy.secrets.proxySocket,
      };
    }

    const hasBoundSecret = this.vault.has(req.secretAlias);
    return {
      allowed: hasBoundSecret,
      egressEvaluation,
      secretEvaluation: hasBoundSecret
        ? secretEvaluation
        : {
            ...secretEvaluation,
            allowed: false,
            action: 'deny',
            reason: `Alias "${req.secretAlias}" has no bound credential in broker vault`,
          },
      redactedHeaders: hasBoundSecret
        ? { [aliasRule.headerName]: `${aliasRule.headerScheme} [REDACTED:${req.secretAlias}]` }
        : {},
      injectedHeaderName: hasBoundSecret ? aliasRule.headerName : null,
      proxySocket: policy.secrets.proxySocket,
    };
  }
}
