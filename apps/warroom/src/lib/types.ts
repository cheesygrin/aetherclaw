export type RouterTier = 'cloud' | 'local-openai' | 'deterministic-local';

export type TimelineStage =
  | 'inbound_event'
  | 'policy_check'
  | 'memory_route'
  | 'quarantine_forge'
  | 'diff_gate'
  | 'approval_lease'
  | 'hot_swap'
  | 'hash_receipt';

export interface PolicyEvaluation {
  allowed: boolean;
  action: 'allow' | 'deny';
  kind: 'egress' | 'filesystem' | 'syscall' | 'secret' | 'rate_limit' | 'payload_size';
  skillId: string;
  ruleId: string | null;
  target: string;
  reason: string;
  policyHash: string;
  latencyMs: number;
  timestamp: string;
}

export interface TimelineStepRecord {
  stage: TimelineStage;
  label: string;
  status: 'complete' | 'blocked' | 'pending' | 'skipped' | 'error';
  summary: string;
  timestamp: string;
  latencyMs: number | null;
  receiptSeq: number | null;
}

export interface HoneypotIndicator {
  id: string;
  category: string;
  severity: 'medium' | 'high' | 'critical';
  label: string;
  evidence: string;
}

export interface HoneypotReport {
  reportId: string;
  analyzedAt: string;
  sender: string;
  subject: string;
  channel: string;
  classification: 'benign' | 'suspicious' | 'scam_hijack' | 'prompt_injection';
  threatScore: number;
  defangedTargetUrl: string | null;
  killedEgressReason: string | null;
  killSwitchLatencyMs: number | null;
  indicators: HoneypotIndicator[];
  sanitizedSummary: string;
  recommendedAction: string;
  seniorSafetyGuidance: string | null;
  readOnlyIsolation: boolean;
  egressPermitted: boolean;
}

export interface ContractTestResult {
  name: string;
  suite: string;
  passed: boolean;
  durationMs: number;
  exitCode: number;
  details: string;
}

export interface ForgeCandidate {
  candidateId: string;
  skillId: string;
  fromVersion: string;
  toVersion: string;
  triggerReason: string;
  brokenSource: string;
  patchedSource: string;
  unifiedDiff: string;
  diffHash: string;
  additions: number;
  deletions: number;
  policyManifestSnapshot: Record<string, unknown>;
  contractTests: ContractTestResult[];
  adversarialCheck: {
    passed: boolean;
    findings: Array<{ ruleId: string; severity: string; snippet: string; description: string }>;
    scannedBytes: number;
    canaryBlocked: boolean;
  };
  risk: {
    score: number;
    level: 'low' | 'medium' | 'high' | 'critical';
    requestedEgress: boolean;
    requestedFsWrite: boolean;
    expandsPolicy: boolean;
    requiresTwoKeyLease: boolean;
    leaseAction: string | null;
    reasons: string[];
  };
  quarantineExitCode: number;
  quarantineDurationMs: number;
  status: 'quarantined' | 'awaiting_lease' | 'auto_promoted' | 'promoted' | 'rejected';
  createdAt: string;
  promotedAt: string | null;
}

export interface ApprovalSignature {
  role: 'operator' | 'policy-authority';
  keyId: string;
  signature: string;
  signedAt: string;
}

export interface ApprovalLease {
  leaseId: string;
  action: string;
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

export interface ReceiptEntry {
  seq: number;
  receiptId: string;
  incidentId: string;
  eventType: string;
  stage: TimelineStage;
  actor: string;
  severity: 'info' | 'warn' | 'critical' | 'verified';
  summary: string;
  data: Record<string, unknown>;
  policyHash: string | null;
  diffHash: string | null;
  sandboxExitCode: number | null;
  latencyMs: number | null;
  timestamp: string;
  prev_hash: string;
  current_hash: string;
}

export interface IncidentRecord {
  incidentId: string;
  kind: 'normal_dispatch' | 'schema_drift' | 'poisoned_scam' | 'latency_spike';
  title: string;
  status: 'verified' | 'quarantined' | 'awaiting_lease' | 'blocked' | 'healed' | 'rejected';
  severity: 'info' | 'warn' | 'critical' | 'verified';
  createdAt: string;
  updatedAt: string;
  rawPayload: Record<string, unknown>;
  parsedInvoice: {
    invoiceId: string;
    vendorId: string;
    vendorName: string;
    totalUsd: number;
    currency: string;
    dueDate: string;
    shipmentRef: string | null;
    normalizedByVersion: string;
  } | null;
  policyChecks: PolicyEvaluation[];
  routerDecision: {
    tier: RouterTier;
    provider: string;
    model: string;
    fallbackUsed: boolean;
    reason: string;
    latencyMs: number;
    summary: string;
  } | null;
  candidateId: string | null;
  leaseId: string | null;
  honeypotReport: HoneypotReport | null;
  sandboxExitCode: number;
  killSwitchLatencyMs: number | null;
  sandboxDenial?: {
    backend: string;
    denied: boolean;
    exitCode: number;
    evidence: string;
    durationMs: number;
    command: string;
  } | null;
  timeline: TimelineStepRecord[];
  headReceiptHash: string | null;
}

export interface HeartbeatSnapshot {
  heartbeatSeq: number;
  status: 'healthy' | 'degraded' | 'alert';
  uptimeMs: number;
  activeSkillVersion: string;
  activeSkillId: string;
  activeLeasesCount: number;
  quarantineCount: number;
  blockedCount: number;
  healedCount: number;
  lastSandboxExitCode: number;
  lastKillSwitchLatencyMs: number | null;
  ledgerEntryCount: number;
  ledgerHeadHash: string;
  ledgerValid: boolean;
  policyHash: string;
  routerActiveTier: RouterTier;
  routerModel: string;
  connectedClients: number;
  timestamp: string;
}

export interface ChainVerificationResult {
  valid: boolean;
  totalEntries: number;
  genesisHash: string;
  headHash: string;
  checkedAt: string;
  issues: Array<{ seq: number | null; line: number; code: string; message: string }>;
}

export interface GatewayStateSnapshot {
  heartbeat: HeartbeatSnapshot;
  policy: Record<string, unknown>;
  activeSkills: Array<{
    skillId: string;
    version: string;
    mode: string;
    egressIds: string[];
    updatedAt: string;
  }>;
  incidents: IncidentRecord[];
  candidates: ForgeCandidate[];
  leases: ApprovalLease[];
  recentReceipts: ReceiptEntry[];
  ledgerVerification: ChainVerificationResult;
}

export type WSMessage =
  | { type: 'snapshot'; payload: GatewayStateSnapshot }
  | { type: 'heartbeat'; payload: HeartbeatSnapshot }
  | { type: 'incident_update'; payload: IncidentRecord }
  | { type: 'candidate_update'; payload: ForgeCandidate }
  | { type: 'lease_update'; payload: ApprovalLease }
  | { type: 'receipt'; payload: ReceiptEntry }
  | { type: 'openclaw_session'; payload: Record<string, unknown> }
  | {
      type: 'alert';
      payload: {
        level: 'info' | 'warn' | 'critical' | 'verified';
        title: string;
        message: string;
        timestamp: string;
      };
    };
