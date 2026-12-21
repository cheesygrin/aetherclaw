import type {
  ApprovalLease,
  ChainVerificationResult,
  ForgeCandidate,
  GatewayStateSnapshot,
  IncidentRecord,
} from './types';

export const GATEWAY_URL = (
  process.env.NEXT_PUBLIC_GATEWAY_URL ?? 'http://127.0.0.1:8787'
).replace(/\/+$/, '');

export const GATEWAY_WS_URL =
  process.env.NEXT_PUBLIC_GATEWAY_WS_URL ??
  `${GATEWAY_URL.replace(/^http/, 'ws')}/ws`;

async function requestJson<T>(path: string, init?: RequestInit): Promise<{ ok: boolean; status: number; data: T }> {
  const res = await fetch(`${GATEWAY_URL}${path}`, {
    ...init,
    headers: {
      'content-type': 'application/json',
      ...(init?.headers ?? {}),
    },
    cache: 'no-store',
  });
  const data = (await res.json()) as T;
  return { ok: res.ok, status: res.status, data };
}

export const gatewayApi = {
  getState: () => requestJson<GatewayStateSnapshot>('/api/state'),
  sendNormalEvent: () => requestJson<{ incident: IncidentRecord }>('/api/events/normal', { method: 'POST', body: '{}' }),
  injectSchemaDrift: (resetToV1First = true) =>
    requestJson<{ incident: IncidentRecord; candidate: ForgeCandidate }>(
      '/api/sabotage/schema-drift',
      { method: 'POST', body: JSON.stringify({ resetToV1First }) }
    ),
  injectPoisonedScam: (scenarioId: string) =>
    requestJson<{ incident: IncidentRecord }>('/api/sabotage/poisoned-payload', {
      method: 'POST',
      body: JSON.stringify({ scenarioId }),
    }),
  injectLatencySpike: () =>
    requestJson<{ incident: IncidentRecord }>('/api/sabotage/latency-spike', {
      method: 'POST',
      body: '{}',
    }),
  requestLease: (candidateId?: string) =>
    requestJson<{ lease: ApprovalLease }>('/api/leases/request', {
      method: 'POST',
      body: JSON.stringify({ candidateId }),
    }),
  signLease: (leaseId: string, role: 'operator' | 'authority' | 'both', diffHash: string) =>
    requestJson<{ lease: ApprovalLease }>(`/api/leases/${leaseId}/sign`, {
      method: 'POST',
      body: JSON.stringify({ role, diffHash }),
    }),
  approveLease: (leaseId: string, diffHash: string, autoDualSign = true) =>
    requestJson<{
      lease: ApprovalLease | null;
      verification: { valid: boolean; code: string; reason: string };
      recoveryVerification: { ok: boolean; invoiceId: string | null; totalUsd: number | null };
    }>(`/api/leases/${leaseId}/approve`, {
      method: 'POST',
      body: JSON.stringify({ diffHash, autoDualSign }),
    }),
  revokeLease: (leaseId: string) =>
    requestJson<{ lease: ApprovalLease }>(`/api/leases/${leaseId}/revoke`, {
      method: 'POST',
      body: '{}',
    }),
  verifyLedger: () => requestJson<ChainVerificationResult>('/api/ledger/verify'),
  resetDemo: () => requestJson<GatewayStateSnapshot>('/api/demo/reset', { method: 'POST', body: '{}' }),
  replayUrl: (incidentId: string, format: 'json' | 'tar.gz') =>
    `${GATEWAY_URL}/api/incidents/${encodeURIComponent(incidentId)}/replay?format=${format}`,
};
