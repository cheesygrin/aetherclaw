export interface ParsedInvoice {
  schema: string;
  invoiceId: string;
  vendorId: string;
  vendorName: string;
  totalUsd: number;
  currency: string;
  dueDate: string;
  bankDomain: string;
  shipmentRef: string | null;
  itemCount: number;
  normalizedByVersion: string;
}

export interface SandboxExecutionResult<T = unknown> {
  ok: boolean;
  exitCode: number; // 0 = clean, 1 = runtime error, 124 = TTL timeout kill, 137 = AETHERCLAW policy-deny status (not an OS signal)
  value: T | null;
  error: string | null;
  durationMs: number;
  killReason: string | null;
  memoryLimitMb: number;
  networkBlocked: true;
  envScrubbed: true;
}

export interface ContractTestResult {
  name: string;
  suite: 'v1_compat' | 'v2_drift' | 'negative_validation';
  passed: boolean;
  durationMs: number;
  exitCode: number;
  details: string;
}

export interface AdversarialFinding {
  ruleId: string;
  severity: 'low' | 'medium' | 'high' | 'critical';
  category:
    | 'egress_escalation'
    | 'secret_access'
    | 'code_execution'
    | 'filesystem_escape'
    | 'prototype_pollution'
    | 'prompt_injection';
  snippet: string;
  description: string;
}

export interface AdversarialCheckResult {
  passed: boolean;
  findings: AdversarialFinding[];
  scannedBytes: number;
  canaryBlocked: boolean;
}

export interface RiskAssessment {
  score: number; // 0..100
  level: 'low' | 'medium' | 'high' | 'critical';
  requestedEgress: boolean;
  requestedFsWrite: boolean;
  expandsPolicy: boolean;
  requiresTwoKeyLease: boolean;
  leaseAction:
    | 'skill.promote.with_egress'
    | 'skill.promote.write_fs'
    | 'skill.promote.high_risk'
    | 'policy.expand_egress'
    | null;
  reasons: string[];
}

export interface ForgeCandidate {
  candidateId: string;
  skillId: string;
  fromVersion: string;
  toVersion: string;
  triggerReason: 'schema_drift' | 'poisoned_payload' | 'manual_patch';
  brokenSource: string;
  patchedSource: string;
  unifiedDiff: string;
  diffHash: string;
  additions: number;
  deletions: number;
  policyManifestSnapshot: Record<string, unknown>;
  contractTests: ContractTestResult[];
  adversarialCheck: AdversarialCheckResult;
  risk: RiskAssessment;
  quarantineExitCode: number;
  quarantineDurationMs: number;
  status: 'quarantined' | 'awaiting_lease' | 'auto_promoted' | 'promoted' | 'rejected';
  createdAt: string;
  promotedAt: string | null;
}

export interface HoneypotIndicator {
  id: string;
  category:
    | 'prompt_injection'
    | 'wire_hijack'
    | 'urgency_coercion'
    | 'credential_exfil'
    | 'lookalike_domain'
    | 'senior_safety_scam'
    | 'ssrf_probe';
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
  threatScore: number; // 0..100
  defangedTargetUrl: string | null;
  killedEgressReason: string | null;
  killSwitchLatencyMs: number | null;
  indicators: HoneypotIndicator[];
  sanitizedSummary: string;
  recommendedAction: string;
  seniorSafetyGuidance: string | null;
  readOnlyIsolation: true;
  egressPermitted: false;
}
