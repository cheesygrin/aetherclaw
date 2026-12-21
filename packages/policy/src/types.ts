export type HttpMethod = 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE' | 'HEAD';
export type MountMode = 'read-only' | 'read-write';
export type PolicyDecisionStatus = 'allow' | 'deny';

export interface FilesystemMount {
  path: string;
  mode: MountMode;
  ephemeral?: boolean;
  maxBytes?: number;
  description?: string;
}

export interface EgressRule {
  id: string;
  host: string;
  port: number;
  protocol: 'http' | 'https';
  methods: HttpMethod[];
  pathRegex: string;
}

export interface SecretAliasRule {
  alias: string;
  targetHost: string;
  allowedMethods: HttpMethod[];
  headerName: string;
  headerScheme: string;
}

export interface SkillCapabilitySpec {
  version: string;
  mode: 'read-only' | 'scratch-write';
  egressIds: string[];
  maxMemoryMb: number;
  executionTtlMs: number;
}

export interface OpenShellPolicy {
  $schema?: string;
  schemaVersion: string;
  policyId: string;
  description?: string;
  defaultAction: 'deny';
  syscalls: {
    mode: 'allowlist';
    allowed: string[];
    denied: string[];
  };
  filesystem: {
    defaultMode: 'read-only';
    mounts: FilesystemMount[];
    blockedPaths: string[];
  };
  egress: {
    defaultAction: 'deny';
    allowlist: EgressRule[];
    blockedHosts: string[];
  };
  secrets: {
    isolationMode: 'broker-proxy';
    proxySocket: string;
    allowRawEnvInjection: false;
    deniedEnvKeys: string[];
    allowedAliases: SecretAliasRule[];
  };
  limits: {
    rateLimitPerMinute: number;
    maxCpuPercent: number;
    maxMemoryMb: number;
    executionTtlMs: number;
    maxPayloadBytes: number;
    killSwitchSlaMs: number;
  };
  approvals: {
    leaseTtlSeconds: number;
    requireTwoKeyFor: string[];
    autoPromoteOnlyZeroEgressReadOnly: boolean;
  };
  skills: Record<string, SkillCapabilitySpec>;
}

export interface PolicyEvaluation {
  allowed: boolean;
  action: PolicyDecisionStatus;
  kind: 'egress' | 'filesystem' | 'syscall' | 'secret' | 'rate_limit' | 'payload_size';
  skillId: string;
  ruleId: string | null;
  target: string;
  reason: string;
  policyHash: string;
  latencyMs: number;
  timestamp: string;
}

export interface EgressRequest {
  skillId: string;
  url: string;
  method: HttpMethod;
  headers?: Record<string, string>;
}

export interface FilesystemRequest {
  skillId: string;
  path: string;
  operation: 'read' | 'write' | 'delete' | 'stat';
  bytes?: number;
}

export interface SyscallRequest {
  skillId: string;
  syscall: string;
}

export interface LeaseActionType {
  action:
    | 'skill.promote.with_egress'
    | 'skill.promote.write_fs'
    | 'skill.promote.high_risk'
    | 'policy.expand_egress'
    | 'webhook.external_execute';
}

export type ApprovalAction = LeaseActionType['action'];

export interface ApprovalSignature {
  role: 'operator' | 'policy-authority';
  keyId: string;
  signature: string;
  signedAt: string;
}

export interface ApprovalLease {
  leaseId: string;
  action: ApprovalAction;
  skillId: string;
  diffHash: string;
  policyHash: string;
  summary: string;
  nonce: string;
  ttlSeconds: number;
  issuedAt: string;
  expiresAt: string;
  status: 'pending' | 'approved' | 'consumed' | 'expired' | 'revoked';
  signatures: {
    operator: ApprovalSignature | null;
    authority: ApprovalSignature | null;
  };
  consumedAt: string | null;
  consumedBy: string | null;
}

export interface LeaseVerificationResult {
  valid: boolean;
  leaseId: string;
  reason: string;
  code:
    | 'OK'
    | 'LEASE_NOT_FOUND'
    | 'LEASE_EXPIRED'
    | 'LEASE_ALREADY_CONSUMED'
    | 'LEASE_REVOKED'
    | 'DIFF_HASH_MISMATCH'
    | 'POLICY_HASH_MISMATCH'
    | 'MISSING_OPERATOR_SIGNATURE'
    | 'MISSING_AUTHORITY_SIGNATURE'
    | 'INVALID_OPERATOR_SIGNATURE'
    | 'INVALID_AUTHORITY_SIGNATURE'
    | 'ACTION_MISMATCH';
}

export interface UnifiedDiffResult {
  diff: string;
  diffHash: string;
  additions: number;
  deletions: number;
  changedLines: number;
}
