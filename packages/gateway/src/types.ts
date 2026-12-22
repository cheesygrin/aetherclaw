import type { SandboxEgressAttempt } from './openshell-driver.js';
import type {
  ChainVerificationResult,
  ReceiptEntry,
  TimelineStage,
} from '@aetherclaw/flight-recorder';
import type { ForgeCandidate, HoneypotReport, ParsedInvoice } from '@aetherclaw/forge';
import type { ApprovalLease, OpenShellPolicy, PolicyEvaluation } from '@aetherclaw/policy';

export type RouterTier = 'cloud' | 'local-openai' | 'deterministic-local';

export interface RouterDecision {
  tier: RouterTier;
  provider: string;
  model: string;
  fallbackUsed: boolean;
  reason: string;
  latencyMs: number;
  summary: string;
}

export interface TimelineStepRecord {
  stage: TimelineStage;
  label: string;
  status: 'complete' | 'blocked' | 'pending' | 'skipped' | 'error';
  summary: string;
  timestamp: string;
  latencyMs: number | null;
  receiptSeq: number | null;
  metadata?: Record<string, unknown>;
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
  parsedInvoice: ParsedInvoice | null;
  policyChecks: PolicyEvaluation[];
  routerDecision: RouterDecision | null;
  candidateId: string | null;
  leaseId: string | null;
  honeypotReport: HoneypotReport | null;
  sandboxExitCode: number;
  killSwitchLatencyMs: number | null;
  /** Real outbound attempt made inside the OpenShell sandbox; null when only the policy gate ran. */
  sandboxDenial?: SandboxEgressAttempt | null;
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

export interface GatewayStateSnapshot {
  heartbeat: HeartbeatSnapshot;
  policy: OpenShellPolicy;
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

import type { OpenClawSessionRecord } from './openclaw-agent.js';

export type WSMessage =
  | { type: 'snapshot'; payload: GatewayStateSnapshot }
  | { type: 'heartbeat'; payload: HeartbeatSnapshot }
  | { type: 'incident_update'; payload: IncidentRecord }
  | { type: 'candidate_update'; payload: ForgeCandidate }
  | { type: 'lease_update'; payload: ApprovalLease }
  | { type: 'receipt'; payload: ReceiptEntry }
  | { type: 'openclaw_session'; payload: OpenClawSessionRecord }
  | { type: 'alert'; payload: { level: 'info' | 'warn' | 'critical' | 'verified'; title: string; message: string; timestamp: string } };
