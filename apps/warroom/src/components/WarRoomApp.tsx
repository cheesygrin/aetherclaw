'use client';

import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { AlertTriangle, CheckCircle2, ShieldAlert, Terminal } from 'lucide-react';
import { AttackFlowGraph } from './AttackFlowGraph';
import { DiffPolicyInspector } from './DiffPolicyInspector';
import { HeaderBar } from './HeaderBar';
import { HoneypotPanel } from './HoneypotPanel';
import { LeaseModal } from './LeaseModal';
import { LedgerDrawer } from './LedgerDrawer';
import { RedTeamArena } from './RedTeamArena';
import { SabotagePanel } from './SabotagePanel';
import { TimelineScrubber } from './TimelineScrubber';
import type {
  ApprovalLease,
  ChainVerificationResult,
  ForgeCandidate,
  GatewayStateSnapshot,
  HeartbeatSnapshot,
  IncidentRecord,
  ReceiptEntry,
  WSMessage,
} from '@/lib/types';
import { GATEWAY_URL, GATEWAY_WS_URL, gatewayApi } from '@/lib/ws-client';

interface ToastMessage {
  id: number;
  level: 'info' | 'warn' | 'critical' | 'verified';
  title: string;
  message: string;
}

export default function WarRoomApp() {
  const [connected, setConnected] = useState(false);
  const [heartbeat, setHeartbeat] = useState<HeartbeatSnapshot | null>(null);
  const [pulseHistory, setPulseHistory] = useState<number[]>([8, 9, 8, 12, 8, 9, 10, 8]);
  const [policy, setPolicy] = useState<Record<string, unknown>>({});
  const [incidents, setIncidents] = useState<IncidentRecord[]>([]);
  const [candidates, setCandidates] = useState<ForgeCandidate[]>([]);
  const [leases, setLeases] = useState<ApprovalLease[]>([]);
  const [receipts, setReceipts] = useState<ReceiptEntry[]>([]);
  const [verification, setVerification] = useState<ChainVerificationResult | null>(null);

  const [selectedIncidentId, setSelectedIncidentId] = useState<string | null>(null);
  const [activeLeaseId, setActiveLeaseId] = useState<string | null>(null);
  const [scamScenario, setScamScenario] = useState('bec-wire-hijack');
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [leaseRejection, setLeaseRejection] = useState<string | null>(null);
  const [toasts, setToasts] = useState<ToastMessage[]>([]);
  const [incidentFilter, setIncidentFilter] = useState<'all' | 'blocked' | 'drift' | 'verified'>('all');
  const [backendLabel, setBackendLabel] = useState('detecting…');
  const toastSeq = useRef(1);

  useEffect(() => {
    fetch(`${GATEWAY_URL}/api/openshell/status`)
      .then((r) => r.json())
      .then((d: { runtime?: { activeBackend?: string } }) => {
        if (d.runtime?.activeBackend) setBackendLabel(d.runtime.activeBackend);
      })
      .catch(() => setBackendLabel('node-vm-policy-enforcer'));
  }, []);

  const pushToast = useCallback(
    (level: ToastMessage['level'], title: string, message: string) => {
      const id = toastSeq.current++;
      setToasts((prev) => [{ id, level, title, message }, ...prev].slice(0, 4));
      setTimeout(() => {
        setToasts((prev) => prev.filter((t) => t.id !== id));
      }, 5000);
    },
    []
  );

  const applySnapshot = useCallback((snap: GatewayStateSnapshot) => {
    setHeartbeat(snap.heartbeat);
    setPolicy(snap.policy);
    setIncidents(snap.incidents);
    setCandidates(snap.candidates);
    setLeases(snap.leases);
    setReceipts(snap.recentReceipts);
    setVerification(snap.ledgerVerification);
    setSelectedIncidentId((curr) => curr ?? snap.incidents[0]?.incidentId ?? null);
    const openLease = snap.leases.find((l) => l.status === 'pending' || l.status === 'approved');
    if (openLease) setActiveLeaseId(openLease.leaseId);
  }, []);

  // Connect live WebSocket stream with automatic reconnect
  useEffect(() => {
    let ws: WebSocket | null = null;
    let reconnectTimer: ReturnType<typeof setTimeout> | null = null;
    let disposed = false;

    const connect = () => {
      if (disposed) return;
      ws = new WebSocket(GATEWAY_WS_URL);

      ws.onopen = () => {
        setConnected(true);
      };

      ws.onmessage = (event) => {
        try {
          const msg = JSON.parse(event.data) as WSMessage;
          switch (msg.type) {
            case 'snapshot':
              applySnapshot(msg.payload);
              break;
            case 'heartbeat':
              setHeartbeat(msg.payload);
              setPulseHistory((prev) => [
                ...prev.slice(-23),
                msg.payload.lastSandboxExitCode === 137
                  ? 18
                  : msg.payload.activeLeasesCount > 0
                    ? 14
                    : 8 + (msg.payload.heartbeatSeq % 3),
              ]);
              break;
            case 'incident_update':
              setIncidents((prev) => {
                const filtered = prev.filter((i) => i.incidentId !== msg.payload.incidentId);
                return [msg.payload, ...filtered];
              });
              setSelectedIncidentId(msg.payload.incidentId);
              break;
            case 'candidate_update':
              setCandidates((prev) => {
                const filtered = prev.filter((c) => c.candidateId !== msg.payload.candidateId);
                return [msg.payload, ...filtered];
              });
              break;
            case 'lease_update':
              setLeases((prev) => {
                const filtered = prev.filter((l) => l.leaseId !== msg.payload.leaseId);
                return [msg.payload, ...filtered];
              });
              if (msg.payload.status === 'pending' || msg.payload.status === 'approved') {
                setActiveLeaseId(msg.payload.leaseId);
              }
              break;
            case 'receipt':
              setReceipts((prev) => {
                if (prev.some((r) => r.receiptId === msg.payload.receiptId)) return prev;
                return [...prev.slice(-149), msg.payload];
              });
              break;
            case 'alert':
              pushToast(msg.payload.level, msg.payload.title, msg.payload.message);
              break;
          }
        } catch {
          // Ignore malformed frames
        }
      };

      ws.onclose = () => {
        setConnected(false);
        if (!disposed) {
          reconnectTimer = setTimeout(connect, 1800);
        }
      };

      ws.onerror = () => {
        ws?.close();
      };
    };

    // Initial REST hydrate while WS negotiates
    gatewayApi
      .getState()
      .then((res) => {
        if (res.ok) applySnapshot(res.data);
      })
      .catch(() => {
        // WS reconnect loop will keep trying
      });

    connect();
    return () => {
      disposed = true;
      if (reconnectTimer) clearTimeout(reconnectTimer);
      ws?.close();
    };
  }, [applySnapshot, pushToast]);

  const selectedIncident = useMemo(
    () => incidents.find((i) => i.incidentId === selectedIncidentId) ?? incidents[0] ?? null,
    [incidents, selectedIncidentId]
  );

  const selectedCandidate = useMemo(() => {
    if (selectedIncident?.candidateId) {
      return candidates.find((c) => c.candidateId === selectedIncident.candidateId) ?? candidates[0] ?? null;
    }
    return candidates[0] ?? null;
  }, [candidates, selectedIncident]);

  const pendingCandidate = useMemo(
    () => candidates.find((c) => c.status === 'awaiting_lease' || c.status === 'quarantined') ?? null,
    [candidates]
  );

  const activeLease = useMemo(
    () => leases.find((l) => l.leaseId === activeLeaseId) ?? null,
    [leases, activeLeaseId]
  );

  const latestHoneypotReport = useMemo(() => {
    if (selectedIncident?.honeypotReport) return selectedIncident.honeypotReport;
    const scamInc = incidents.find((i) => i.honeypotReport !== null);
    return scamInc?.honeypotReport ?? null;
  }, [incidents, selectedIncident]);

  const filteredIncidents = useMemo(() => {
    return incidents.filter((inc) => {
      if (incidentFilter === 'blocked') return inc.kind === 'poisoned_scam';
      if (incidentFilter === 'drift') return inc.kind === 'schema_drift';
      if (incidentFilter === 'verified') return inc.status === 'verified' || inc.status === 'healed';
      return true;
    });
  }, [incidents, incidentFilter]);

  const runAction = async (label: string, fn: () => Promise<void>) => {
    setBusyAction(label);
    try {
      await fn();
    } catch (err) {
      pushToast('critical', 'Action Failed', err instanceof Error ? err.message : String(err));
    } finally {
      setBusyAction(null);
    }
  };

  const handleExport = (format: 'json' | 'tar.gz') => {
    if (!selectedIncident) return;
    const url = gatewayApi.replayUrl(selectedIncident.incidentId, format);
    window.open(url, '_blank', 'noopener,noreferrer');
    pushToast('info', 'Replay Exported', `Downloading deterministic ${format} bundle for ${selectedIncident.incidentId}.`);
  };

  return (
    <div className="min-h-screen pb-10">
      <HeaderBar heartbeat={heartbeat} connected={connected} pulseHistory={pulseHistory} />

      <main className="mx-auto max-w-[1600px] space-y-4 px-4 pt-4">
        {/* Offline warning banner */}
        {!connected && (
          <div className="flex items-center justify-between gap-3 rounded-lg border border-[#FF2E55]/45 bg-[#FF2E55]/12 px-4 py-2.5 font-mono text-xs text-[#FF2E55]">
            <span className="flex items-center gap-2">
              <AlertTriangle className="h-4 w-4" />
              Reconnecting to AETHERCLAW Gateway at {GATEWAY_WS_URL}… Start it with <code className="text-white">pnpm dev</code>
            </span>
          </div>
        )}

        {/* Animated Live Enforcement Topology */}
        <AttackFlowGraph
          incident={selectedIncident}
          backendLabel={backendLabel}
          lastKillLatencyMs={heartbeat?.lastKillSwitchLatencyMs ?? null}
          activeSkillVersion={heartbeat?.activeSkillVersion ?? '1.0.0'}
        />

        {/* Sabotage Control Panel */}
        <SabotagePanel
          busyAction={busyAction}
          canRequestLease={Boolean(pendingCandidate)}
          scamScenario={scamScenario}
          onScamScenarioChange={setScamScenario}
          selectedIncidentId={selectedIncident?.incidentId ?? null}
          onSendNormalEvent={() =>
            runAction('normal', async () => {
              const res = await gatewayApi.sendNormalEvent();
              if (res.ok) {
                setSelectedIncidentId(res.data.incident.incidentId);
                pushToast('verified', 'Workshop Invoice Verified', `${res.data.incident.parsedInvoice?.invoiceId ?? 'Event'} passed OpenShell checks.`);
              }
            })
          }
          onInjectLatencySpike={() =>
            runAction('latency', async () => {
              const res = await gatewayApi.injectLatencySpike();
              if (res.ok) {
                setSelectedIncidentId(res.data.incident.incidentId);
                pushToast('warn', 'Latency Failover Engaged', 'Tiered router failed over to deterministic-local with 0 dropped heartbeats.');
              }
            })
          }
          onInjectSchemaDrift={() =>
            runAction('drift', async () => {
              setLeaseRejection(null);
              const res = await gatewayApi.injectSchemaDrift(true);
              if (res.ok) {
                setSelectedIncidentId(res.data.incident.incidentId);
                pushToast(
                  'warn',
                  'Schema Drift Quarantined',
                  `Forge synthesized ${res.data.candidate.toVersion} (risk ${res.data.candidate.risk.score}/100). Request a Two-Key Lease to hot-swap.`
                );
              }
            })
          }
          onInjectPoisonedScam={() =>
            runAction('scam', async () => {
              const res = await gatewayApi.injectPoisonedScam(scamScenario);
              if (res.ok) {
                setSelectedIncidentId(res.data.incident.incidentId);
              }
            })
          }
          onRequestLease={() =>
            runAction('lease', async () => {
              setLeaseRejection(null);
              const res = await gatewayApi.requestLease(pendingCandidate?.candidateId);
              if (res.ok) {
                setActiveLeaseId(res.data.lease.leaseId);
                pushToast('warn', '60s Two-Key Lease Minted', `${res.data.lease.leaseId} bound to exact SHA-256 diffHash.`);
              }
            })
          }
          onVerifyLedger={() =>
            runAction('verify', async () => {
              const res = await gatewayApi.verifyLedger();
              if (res.ok) {
                setVerification(res.data);
                pushToast(
                  res.data.valid ? 'verified' : 'critical',
                  res.data.valid ? 'Hash Chain Verified' : 'Tamper Detected!',
                  res.data.valid
                    ? `All ${res.data.totalEntries} flight-recorder receipts verified intact.`
                    : res.data.issues[0]?.message ?? 'Ledger integrity check failed.'
                );
              }
            })
          }
          onExportTarGz={() => handleExport('tar.gz')}
          onResetDemo={() =>
            runAction('reset', async () => {
              const res = await gatewayApi.resetDemo();
              if (res.ok) {
                applySnapshot(res.data);
                setActiveLeaseId(null);
                setLeaseRejection(null);
                pushToast('info', 'Demo Reset', 'invoice-parser restored to v1.0.0; ledger remained append-only.');
              }
            })
          }
        />

        {/* Active 60-Second Two-Key Approval Lease Card */}
        {activeLease && (
          <LeaseModal
            lease={activeLease}
            busy={busyAction !== null}
            rejectionMessage={leaseRejection}
            onSignKey={(role) =>
              runAction(`sign-${role}`, async () => {
                setLeaseRejection(null);
                const res = await gatewayApi.signLease(activeLease.leaseId, role, activeLease.diffHash);
                if (res.ok) {
                  pushToast('info', `Signed (${role})`, `Key signature applied to ${activeLease.leaseId}.`);
                }
              })
            }
            onTestTamperedHash={() =>
              runAction('tamper-test', async () => {
                const fakeHash = 'deadbeef'.repeat(8);
                const res = await gatewayApi.approveLease(activeLease.leaseId, fakeHash, false);
                const msg = `${res.data.verification.code}: ${res.data.verification.reason}`;
                setLeaseRejection(msg);
                pushToast('critical', 'Tampered Hash Rejected (403)', msg);
              })
            }
            onApproveAndHotSwap={() =>
              runAction('approve', async () => {
                setLeaseRejection(null);
                const res = await gatewayApi.approveLease(activeLease.leaseId, activeLease.diffHash, true);
                if (!res.ok || !res.data.verification.valid) {
                  const msg = `${res.data.verification.code}: ${res.data.verification.reason}`;
                  setLeaseRejection(msg);
                  pushToast('critical', 'Lease Rejected', msg);
                }
              })
            }
            onRevoke={() =>
              runAction('revoke', async () => {
                await gatewayApi.revokeLease(activeLease.leaseId);
                pushToast('warn', 'Lease Revoked', `${activeLease.leaseId} invalidated.`);
              })
            }
            onDismiss={() => setActiveLeaseId(null)}
          />
        )}

        {/* Interactive 8-Stage Incident Timeline Scrubber */}
        <TimelineScrubber incident={selectedIncident} />

        {/* Judge Proof Lab: 10-Vector Red-Team Blitz, Custom Drift JSON, OpenShell YAML, Tamper Proof */}
        <RedTeamArena
          onCustomDriftSynthesized={(incidentId) => setSelectedIncidentId(incidentId)}
          onAlert={pushToast}
        />

        {/* Main 2-column telemetry stage */}
        <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
          {/* Left: Incident Rail + Live Diff & Policy Inspector */}
          <div className="space-y-4 xl:col-span-7">
            {/* Compact incident selector strip */}
            <section className="panel-card rounded-xl p-4">
              <div className="mb-2.5 flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <Terminal className="h-4 w-4 text-[#00F0FF]" />
                  <h2 className="text-xs font-bold tracking-[0.12em] text-white uppercase">
                    Incident Stream ({filteredIncidents.length})
                  </h2>
                </div>
                <div className="flex items-center gap-1 font-mono text-[10px]">
                  {(['all', 'blocked', 'drift', 'verified'] as const).map((f) => (
                    <button
                      key={f}
                      onClick={() => setIncidentFilter(f)}
                      className={`rounded border px-2 py-0.5 uppercase transition ${
                        incidentFilter === f
                          ? 'border-[#00F0FF]/50 bg-[#00F0FF]/15 text-[#00F0FF]'
                          : 'border-white/10 bg-white/5 text-[#8B9BB4] hover:text-white'
                      }`}
                    >
                      {f}
                    </button>
                  ))}
                </div>
              </div>

              <div className="flex gap-2 overflow-x-auto pb-1">
                {filteredIncidents.map((inc) => {
                  const selected = selectedIncident?.incidentId === inc.incidentId;
                  const accent =
                    inc.status === 'blocked'
                      ? 'border-[#FF2E55]/45 text-[#FF2E55]'
                      : inc.status === 'awaiting_lease' || inc.status === 'quarantined'
                        ? 'border-[#FFB800]/45 text-[#FFB800]'
                        : inc.status === 'healed'
                          ? 'border-[#00E676]/50 text-[#00E676]'
                          : 'border-[#00F0FF]/35 text-[#00F0FF]';
                  return (
                    <button
                      key={inc.incidentId}
                      onClick={() => setSelectedIncidentId(inc.incidentId)}
                      className={`min-w-[215px] shrink-0 rounded-lg border px-3 py-2 text-left transition ${
                        selected
                          ? `${accent} bg-white/[0.08]`
                          : 'border-white/10 bg-[#07090D]/80 text-[#CBD5E1] hover:border-white/25'
                      }`}
                    >
                      <div className="flex items-center justify-between font-mono text-[10px]">
                        <span className="font-bold uppercase">{inc.status.replace('_', ' ')}</span>
                        <span className="text-[#8B9BB4]">exit:{inc.sandboxExitCode}</span>
                      </div>
                      <div className="mt-1 truncate text-xs font-semibold text-white">{inc.title}</div>
                      <div className="mt-0.5 font-mono text-[10px] text-[#8B9BB4]">
                        {inc.incidentId}
                        {inc.killSwitchLatencyMs !== null ? ` • ${inc.killSwitchLatencyMs}ms` : ''}
                      </div>
                    </button>
                  );
                })}
              </div>
            </section>

            <DiffPolicyInspector
              candidate={selectedCandidate}
              policy={policy}
              policyHash={heartbeat?.policyHash ?? ''}
            />
          </div>

          {/* Right: Scam Honeypot Deputy + Flight-Recorder Ledger */}
          <div className="space-y-4 xl:col-span-5">
            <HoneypotPanel report={latestHoneypotReport} />
            <LedgerDrawer
              receipts={receipts}
              verification={verification}
              selectedIncidentId={selectedIncident?.incidentId ?? null}
              onExportJson={() => handleExport('json')}
              onExportTarGz={() => handleExport('tar.gz')}
            />
          </div>
        </div>
      </main>

      {/* Live Toast Notifications */}
      <div className="fixed right-4 bottom-4 z-50 flex w-[340px] max-w-[calc(100vw-2rem)] flex-col gap-2">
        {toasts.map((t) => {
          const style =
            t.level === 'critical'
              ? 'border-[#FF2E55]/60 bg-[#14070B]/95 text-[#FF2E55]'
              : t.level === 'warn'
                ? 'border-[#FFB800]/60 bg-[#141007]/95 text-[#FFB800]'
                : t.level === 'verified'
                  ? 'border-[#00E676]/60 bg-[#07140D]/95 text-[#00E676]'
                  : 'border-[#00F0FF]/55 bg-[#071114]/95 text-[#00F0FF]';
          return (
            <div key={t.id} className={`rounded-lg border p-3 shadow-2xl backdrop-blur-md ${style}`}>
              <div className="flex items-center gap-2 font-mono text-[11px] font-bold uppercase">
                {t.level === 'critical' ? (
                  <ShieldAlert className="h-3.5 w-3.5" />
                ) : (
                  <CheckCircle2 className="h-3.5 w-3.5" />
                )}
                <span>{t.title}</span>
              </div>
              <p className="mt-1 text-xs text-[#E8EEF7]">{t.message}</p>
            </div>
          );
        })}
      </div>
    </div>
  );
}
