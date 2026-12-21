'use client';

import type { IncidentRecord } from '@/lib/types';

interface AttackFlowGraphProps {
  incident: IncidentRecord | null;
  backendLabel: string;
  lastKillLatencyMs: number | null;
  activeSkillVersion: string;
}

export function AttackFlowGraph({
  incident,
  backendLabel,
  lastKillLatencyMs,
  activeSkillVersion,
}: AttackFlowGraphProps) {
  const mode =
    incident?.kind === 'poisoned_scam'
      ? 'blocked'
      : incident?.status === 'healed'
        ? 'healed'
        : incident?.kind === 'schema_drift'
          ? 'drift'
          : 'healthy';

  const isPatched = activeSkillVersion.includes('patched') || activeSkillVersion.includes('dynamic');

  return (
    <section className="panel-card overflow-hidden rounded-xl px-4 py-3">
      <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2 font-mono text-[10.5px] font-bold tracking-[0.14em] text-white uppercase">
          <span
            className={`inline-block h-2 w-2 rounded-full ${
              mode === 'blocked'
                ? 'bg-[#FF2E55] shadow-[0_0_8px_#FF2E55]'
                : mode === 'drift'
                  ? 'bg-[#FFB800] shadow-[0_0_8px_#FFB800]'
                  : 'bg-[#00E676] shadow-[0_0_8px_#00E676]'
            }`}
          />
          Live OpenShell Enforcement Topology
        </div>
        <div className="flex flex-wrap items-center gap-2 font-mono text-[10px]">
          <span className="rounded border border-[#00F0FF]/35 bg-[#00F0FF]/10 px-2 py-0.5 text-[#00F0FF]">
            BACKEND: {backendLabel}
          </span>
          <span className="rounded border border-white/15 bg-white/5 px-2 py-0.5 text-[#CBD5E1]">
            {mode === 'blocked'
              ? `EGRESS KILLED • ${lastKillLatencyMs ?? 0.05}ms`
              : mode === 'drift'
                ? 'QUARANTINE SYNTHESIS ACTIVE'
                : mode === 'healed'
                  ? `SELF-HEALED → ${activeSkillVersion}`
                  : 'ZERO-TRUST PASS THROUGH'}
          </span>
        </div>
      </div>

      <svg
        viewBox="0 0 1120 138"
        className="h-[112px] w-full select-none md:h-[126px]"
        role="img"
        aria-label="Live OpenShell attack and self-healing flow graph"
      >
        <defs>
          <filter id="glowCyan" x="-30%" y="-30%" width="160%" height="160%">
            <feGaussianBlur stdDeviation="3" result="blur" />
            <feMerge>
              <feMergeNode in="blur" />
              <feMergeNode in="SourceGraphic" />
            </feMerge>
          </filter>
          <filter id="glowRed" x="-30%" y="-30%" width="160%" height="160%">
            <feGaussianBlur stdDeviation="3.5" result="blur" />
            <feMerge>
              <feMergeNode in="blur" />
              <feMergeNode in="SourceGraphic" />
            </feMerge>
          </filter>
          <style>{`
            @keyframes dashMove {
              to { stroke-dashoffset: -28; }
            }
            .flow-active {
              stroke-dasharray: 8 6;
              animation: dashMove 0.7s linear infinite;
            }
          `}</style>
        </defs>

        {/* Paths */}
        {/* Inbound -> OpenShell */}
        <path
          d="M 162 69 L 258 69"
          stroke={mode === 'blocked' ? '#FF2E55' : mode === 'drift' ? '#FFB800' : '#00F0FF'}
          strokeWidth="2.5"
          className="flow-active"
          fill="none"
        />

        {/* OpenShell -> Kill-Switch -> Honeypot (top branch) */}
        <path
          d="M 418 52 C 460 52, 465 30, 515 30 L 620 30"
          stroke={mode === 'blocked' ? '#FF2E55' : 'rgba(255,46,85,0.28)'}
          strokeWidth={mode === 'blocked' ? '3' : '1.6'}
          className={mode === 'blocked' ? 'flow-active' : ''}
          fill="none"
        />
        <path
          d="M 790 30 L 892 30"
          stroke={mode === 'blocked' ? '#FF2E55' : 'rgba(255,46,85,0.24)'}
          strokeWidth={mode === 'blocked' ? '2.5' : '1.4'}
          className={mode === 'blocked' ? 'flow-active' : ''}
          fill="none"
        />

        {/* OpenShell -> Forge -> 2-Key -> Hot-Swap (bottom branch) */}
        <path
          d="M 418 86 C 460 86, 465 106, 515 106 L 560 106"
          stroke={mode === 'drift' ? '#FFB800' : mode === 'healed' ? '#00E676' : 'rgba(0,240,255,0.28)'}
          strokeWidth={mode === 'drift' || mode === 'healed' ? '3' : '1.6'}
          className={mode === 'drift' || mode === 'healed' ? 'flow-active' : ''}
          fill="none"
        />
        <path
          d="M 706 106 L 758 106"
          stroke={mode === 'drift' ? '#FFB800' : mode === 'healed' ? '#00E676' : 'rgba(148,163,184,0.25)'}
          strokeWidth={mode === 'drift' || mode === 'healed' ? '2.8' : '1.5'}
          className={mode === 'drift' || mode === 'healed' ? 'flow-active' : ''}
          fill="none"
        />
        <path
          d="M 902 106 L 948 106"
          stroke={mode === 'healed' ? '#00E676' : 'rgba(0,230,118,0.25)'}
          strokeWidth={mode === 'healed' ? '3' : '1.5'}
          className={mode === 'healed' ? 'flow-active' : ''}
          fill="none"
        />

        {/* Node 1: Inbound */}
        <g transform="translate(12,41)">
          <rect width="150" height="56" rx="8" fill="#0B111A" stroke="#00F0FF" strokeOpacity="0.55" strokeWidth="1.4" />
          <text x="12" y="21" fill="#00F0FF" fontSize="9.5" fontFamily="monospace" fontWeight="700">OPENCLAW BUS</text>
          <text x="12" y="38" fill="#E8EEF7" fontSize="11.5" fontWeight="600">Inbound Webhook</text>
          <text x="12" y="50" fill="#8B9BB4" fontSize="8.8" fontFamily="monospace">invoice / SMS / API</text>
        </g>

        {/* Node 2: OpenShell Gate */}
        <g transform="translate(258,34)">
          <rect
            width="160"
            height="70"
            rx="10"
            fill="#0A121D"
            stroke={mode === 'blocked' ? '#FF2E55' : mode === 'drift' ? '#FFB800' : '#00F0FF'}
            strokeWidth="2"
            filter={mode === 'blocked' ? 'url(#glowRed)' : 'url(#glowCyan)'}
          />
          <text
            x="14"
            y="22"
            fill={mode === 'blocked' ? '#FF2E55' : '#00F0FF'}
            fontSize="9.5"
            fontFamily="monospace"
            fontWeight="700"
          >
            NVIDIA OPENSHELL
          </text>
          <text x="14" y="40" fill="#FFFFFF" fontSize="12" fontWeight="700">Default-Deny Gate</text>
          <text x="14" y="54" fill="#8B9BB4" fontSize="8.5" fontFamily="monospace">ro rootfs • broker keys</text>
          <text x="14" y="64" fill="#00E676" fontSize="8" fontFamily="monospace">policy.yaml v1</text>
        </g>

        {/* Top Node A: Kill-Switch */}
        <g transform="translate(515,6)">
          <rect
            width="275"
            height="48"
            rx="8"
            fill={mode === 'blocked' ? '#240810' : '#0B1018'}
            stroke="#FF2E55"
            strokeOpacity={mode === 'blocked' ? '0.95' : '0.35'}
            strokeWidth={mode === 'blocked' ? '2' : '1.2'}
          />
          <text x="14" y="21" fill="#FF2E55" fontSize="10" fontFamily="monospace" fontWeight="700">
            {mode === 'blocked' ? '✖ SOCKET KILLED — EXIT 137' : 'EGRESS KILL-SWITCH'}
          </text>
          <text x="14" y="37" fill="#E8EEF7" fontSize="10" fontFamily="monospace">
            {mode === 'blocked'
              ? `Blocked in ${lastKillLatencyMs ?? 0.05}ms • 0 bytes leaked`
              : 'Denies evil domains, SSRF, raw keys'}
          </text>
        </g>

        {/* Top Node B: Honeypot Deputy */}
        <g transform="translate(892,6)">
          <rect
            width="216"
            height="48"
            rx="8"
            fill={mode === 'blocked' ? '#1E0910' : '#0B1018'}
            stroke={mode === 'blocked' ? '#FF2E55' : '#8B9BB4'}
            strokeOpacity={mode === 'blocked' ? '0.85' : '0.28'}
            strokeWidth="1.4"
          />
          <text x="14" y="21" fill={mode === 'blocked' ? '#FFB800' : '#94A3B8'} fontSize="10" fontFamily="monospace" fontWeight="700">
            HONEYPOT DEPUTY
          </text>
          <text x="14" y="37" fill="#CBD5E1" fontSize="9.5" fontFamily="monospace">
            READ-ONLY • ZERO EGRESS
          </text>
        </g>

        {/* Bottom Node A: Quarantine Forge */}
        <g transform="translate(560,82)">
          <rect
            width="146"
            height="48"
            rx="8"
            fill={mode === 'drift' ? '#1C1406' : '#0B1018'}
            stroke="#FFB800"
            strokeOpacity={mode === 'drift' ? '0.95' : '0.35'}
            strokeWidth={mode === 'drift' ? '2' : '1.2'}
          />
          <text x="12" y="21" fill="#FFB800" fontSize="9.5" fontFamily="monospace" fontWeight="700">
            SKILL FORGE
          </text>
          <text x="12" y="37" fill="#E8EEF7" fontSize="9.5" fontFamily="monospace">
            Quarantine VM
          </text>
        </g>

        {/* Bottom Node B: 2-Key Lease */}
        <g transform="translate(758,82)">
          <rect
            width="144"
            height="48"
            rx="8"
            fill={mode === 'drift' ? '#191408' : mode === 'healed' ? '#071B11' : '#0B1018'}
            stroke={mode === 'healed' ? '#00E676' : '#00F0FF'}
            strokeOpacity={mode === 'drift' || mode === 'healed' ? '0.9' : '0.32'}
            strokeWidth="1.4"
          />
          <text x="12" y="21" fill={mode === 'healed' ? '#00E676' : '#00F0FF'} fontSize="9.5" fontFamily="monospace" fontWeight="700">
            2-KEY LEASE
          </text>
          <text x="12" y="37" fill="#E8EEF7" fontSize="9.5" fontFamily="monospace">
            60s • SHA-256
          </text>
        </g>

        {/* Bottom Node C: Hot-Swap */}
        <g transform="translate(948,82)">
          <rect
            width="160"
            height="48"
            rx="8"
            fill={isPatched ? '#071C12' : '#0B1018'}
            stroke="#00E676"
            strokeOpacity={isPatched ? '0.95' : '0.32'}
            strokeWidth={isPatched ? '2' : '1.2'}
          />
          <text x="12" y="21" fill="#00E676" fontSize="9.5" fontFamily="monospace" fontWeight="700">
            {isPatched ? '✓ HOT-SWAPPED' : 'HOT-SWAP TARGET'}
          </text>
          <text x="12" y="37" fill="#E8EEF7" fontSize="9.5" fontFamily="monospace">
            {activeSkillVersion}
          </text>
        </g>
      </svg>
    </section>
  );
}
