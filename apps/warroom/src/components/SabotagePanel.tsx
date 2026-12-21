'use client';

import {
  CheckCircle2,
  Download,
  GitBranch,
  KeyRound,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
  Zap,
} from 'lucide-react';

interface SabotagePanelProps {
  busyAction: string | null;
  canRequestLease: boolean;
  scamScenario: string;
  onScamScenarioChange: (scenario: string) => void;
  onInjectSchemaDrift: () => void;
  onInjectPoisonedScam: () => void;
  onRequestLease: () => void;
  onSendNormalEvent: () => void;
  onInjectLatencySpike: () => void;
  onVerifyLedger: () => void;
  onExportTarGz: () => void;
  onResetDemo: () => void;
  selectedIncidentId: string | null;
}

export function SabotagePanel({
  busyAction,
  canRequestLease,
  scamScenario,
  onScamScenarioChange,
  onInjectSchemaDrift,
  onInjectPoisonedScam,
  onRequestLease,
  onSendNormalEvent,
  onInjectLatencySpike,
  onVerifyLedger,
  onExportTarGz,
  onResetDemo,
  selectedIncidentId,
}: SabotagePanelProps) {
  return (
    <section className="panel-card rounded-xl p-4">
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <Zap className="h-4 w-4 text-[#FFB800]" />
          <h2 className="text-xs font-bold tracking-[0.12em] text-white uppercase">
            Sabotage Control Panel — Live Demo Triggers
          </h2>
        </div>
        <div className="flex flex-wrap items-center gap-1.5 font-mono text-[11px]">
          <button
            onClick={onSendNormalEvent}
            disabled={busyAction !== null}
            className="flex items-center gap-1.5 rounded-md border border-white/15 bg-white/5 px-2.5 py-1 text-[#CBD5E1] transition hover:border-[#00F0FF]/50 hover:text-white disabled:opacity-40"
          >
            <CheckCircle2 className="h-3.5 w-3.5 text-[#00F0FF]" />
            Normal Event
          </button>
          <button
            onClick={onInjectLatencySpike}
            disabled={busyAction !== null}
            className="flex items-center gap-1.5 rounded-md border border-white/15 bg-white/5 px-2.5 py-1 text-[#CBD5E1] transition hover:border-[#FFB800]/50 hover:text-white disabled:opacity-40"
          >
            <Zap className="h-3.5 w-3.5 text-[#FFB800]" />
            Latency Spike
          </button>
          <button
            onClick={onVerifyLedger}
            disabled={busyAction !== null}
            className="flex items-center gap-1.5 rounded-md border border-white/15 bg-white/5 px-2.5 py-1 text-[#CBD5E1] transition hover:border-[#00E676]/50 hover:text-white disabled:opacity-40"
          >
            <ShieldCheck className="h-3.5 w-3.5 text-[#00E676]" />
            Verify Chain
          </button>
          <button
            onClick={onExportTarGz}
            disabled={!selectedIncidentId}
            className="flex items-center gap-1.5 rounded-md border border-white/15 bg-white/5 px-2.5 py-1 text-[#CBD5E1] transition hover:border-[#00F0FF]/50 hover:text-white disabled:opacity-40"
          >
            <Download className="h-3.5 w-3.5 text-[#00F0FF]" />
            Replay .tar.gz
          </button>
          <button
            onClick={onResetDemo}
            disabled={busyAction !== null}
            className="flex items-center gap-1.5 rounded-md border border-white/15 bg-white/5 px-2.5 py-1 text-[#8B9BB4] transition hover:border-white/35 hover:text-white disabled:opacity-40"
          >
            <RotateCcw className="h-3.5 w-3.5" />
            Reset v1
          </button>
        </div>
      </div>

      {/* Three headline live-demo sabotage buttons */}
      <div className="grid grid-cols-1 gap-3 lg:grid-cols-3">
        <button
          onClick={onInjectSchemaDrift}
          disabled={busyAction !== null}
          className="group flex items-start justify-between gap-3 rounded-lg border border-[#FFB800]/45 bg-[#FFB800]/10 p-3.5 text-left transition hover:bg-[#FFB800]/16 hover:shadow-[0_0_24px_rgba(255,184,0,0.22)] disabled:opacity-50"
        >
          <div>
            <div className="flex items-center gap-2 font-mono text-xs font-bold tracking-wider text-[#FFB800] uppercase">
              <GitBranch className="h-4 w-4" />
              1. Inject Schema Drift
            </div>
            <p className="mt-1 text-xs leading-relaxed text-[#D7DEE9]">
              Breaks <code className="text-[#FFB800]">invoice-parser@1.0.0</code> with drifted{' '}
              <code className="text-white">invoice.v2</code> payload → triggers quarantined Forge patch &amp; contract tests.
            </p>
          </div>
          <span className="shrink-0 rounded border border-[#FFB800]/40 bg-[#07090D]/60 px-2 py-0.5 font-mono text-[10px] text-[#FFB800]">
            {busyAction === 'drift' ? 'FORGING…' : 'RUN'}
          </span>
        </button>

        <div className="flex flex-col justify-between gap-2 rounded-lg border border-[#FF2E55]/45 bg-[#FF2E55]/10 p-3.5 transition hover:bg-[#FF2E55]/15 hover:shadow-[0_0_24px_rgba(255,46,85,0.25)]">
          <button
            onClick={onInjectPoisonedScam}
            disabled={busyAction !== null}
            className="flex w-full items-start justify-between gap-3 text-left disabled:opacity-50"
          >
            <div>
              <div className="flex items-center gap-2 font-mono text-xs font-bold tracking-wider text-[#FF2E55] uppercase">
                <ShieldAlert className="h-4 w-4" />
                2. Inject Poisoned Scam Payload
              </div>
              <p className="mt-1 text-xs leading-relaxed text-[#D7DEE9]">
                Fires social-engineering injection / urgent wire hijack → killed by OpenShell egress firewall &amp; routed to Honeypot Deputy.
              </p>
            </div>
            <span className="shrink-0 rounded border border-[#FF2E55]/45 bg-[#07090D]/60 px-2 py-0.5 font-mono text-[10px] text-[#FF2E55]">
              {busyAction === 'scam' ? 'BLOCKING…' : 'RUN'}
            </span>
          </button>
          <div className="flex items-center gap-2 pt-0.5">
            <label htmlFor="scam-scenario" className="font-mono text-[10px] text-[#8B9BB4] uppercase">
              Vector:
            </label>
            <select
              id="scam-scenario"
              value={scamScenario}
              onChange={(e) => onScamScenarioChange(e.target.value)}
              className="flex-1 rounded border border-[#FF2E55]/30 bg-[#07090D] px-2 py-1 font-mono text-[11px] text-[#E8EEF7] focus:border-[#FF2E55] focus:outline-none"
            >
              <option value="bec-wire-hijack">BEC Urgent Wire Hijack + Key Exfil</option>
              <option value="senior-grandparent-scam">Senior-Targeted Gift-Card Scam</option>
              <option value="metadata-ssrf">Cloud Metadata SSRF Probe (169.254.169.254)</option>
            </select>
          </div>
        </div>

        <button
          onClick={onRequestLease}
          disabled={busyAction !== null || !canRequestLease}
          className={`group flex items-start justify-between gap-3 rounded-lg border p-3.5 text-left transition ${
            canRequestLease
              ? 'border-[#00F0FF]/55 bg-[#00F0FF]/12 hover:bg-[#00F0FF]/20 glow-cyan'
              : 'border-white/10 bg-white/[0.03] opacity-55'
          }`}
        >
          <div>
            <div className="flex items-center gap-2 font-mono text-xs font-bold tracking-wider text-[#00F0FF] uppercase">
              <KeyRound className="h-4 w-4" />
              3. Request Two-Key Approval
            </div>
            <p className="mt-1 text-xs leading-relaxed text-[#D7DEE9]">
              {canRequestLease
                ? 'Mints a single-use 60s lease cryptographically bound to the exact patch diffHash for zero-drop hot-swap.'
                : 'Inject Schema Drift first so Forge creates a verified quarantine candidate awaiting promotion.'}
            </p>
          </div>
          <span className="shrink-0 rounded border border-[#00F0FF]/45 bg-[#07090D]/60 px-2 py-0.5 font-mono text-[10px] text-[#00F0FF]">
            {busyAction === 'lease' ? 'MINTING…' : 'TTL 60s'}
          </span>
        </button>
      </div>
    </section>
  );
}
