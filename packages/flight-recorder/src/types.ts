export type ReceiptEventType =
  | 'inbound_event'
  | 'policy_check'
  | 'egress_blocked'
  | 'memory_lookup'
  | 'model_route'
  | 'honeypot_analysis'
  | 'forge_quarantine'
  | 'forge_contract_test'
  | 'forge_adversarial_check'
  | 'diff_gate'
  | 'lease_issued'
  | 'lease_signed'
  | 'lease_approved'
  | 'lease_rejected'
  | 'lease_consumed'
  | 'skill_hotswap'
  | 'sandbox_exit'
  | 'gateway_boot'
  | 'replay_exported';

export type TimelineStage =
  | 'inbound_event'
  | 'policy_check'
  | 'memory_route'
  | 'quarantine_forge'
  | 'diff_gate'
  | 'approval_lease'
  | 'hot_swap'
  | 'hash_receipt';

export interface ReceiptPayloadInput {
  incidentId: string;
  eventType: ReceiptEventType;
  stage: TimelineStage;
  actor: string;
  severity: 'info' | 'warn' | 'critical' | 'verified';
  summary: string;
  data: Record<string, unknown>;
  policyHash?: string | null;
  diffHash?: string | null;
  sandboxExitCode?: number | null;
  latencyMs?: number | null;
  timestamp?: string;
}

export interface ReceiptEntry {
  seq: number;
  receiptId: string;
  incidentId: string;
  eventType: ReceiptEventType;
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

export interface ChainVerificationIssue {
  seq: number | null;
  line: number;
  code:
    | 'INVALID_JSON'
    | 'SEQUENCE_GAP'
    | 'PREV_HASH_MISMATCH'
    | 'CURRENT_HASH_MISMATCH'
    | 'MISSING_FIELD';
  message: string;
}

export interface ChainVerificationResult {
  valid: boolean;
  totalEntries: number;
  genesisHash: string;
  headHash: string;
  checkedAt: string;
  issues: ChainVerificationIssue[];
}

export interface ReplayBundleManifest {
  bundleFormat: 'aetherclaw-replay/v1';
  incidentId: string;
  exportedAt: string;
  entryCount: number;
  firstHash: string | null;
  headHash: string | null;
  ledgerHeadHash: string;
  chainValid: boolean;
  artifacts: Array<{
    name: string;
    sha256: string;
    bytes: number;
  }>;
}

export interface ReplayJsonBundle {
  manifest: ReplayBundleManifest;
  incidentSnapshot: Record<string, unknown> | null;
  receipts: ReceiptEntry[];
  verification: ChainVerificationResult;
}
