'use client';

import { useState } from 'react';
import { CheckCircle2, Code2, FileCode2, Shield, ShieldCheck, XCircle } from 'lucide-react';
import type { ForgeCandidate } from '@/lib/types';

interface DiffPolicyInspectorProps {
  candidate: ForgeCandidate | null;
  policy: Record<string, unknown>;
  policyHash: string;
}

type InspectorTab = 'unified' | 'side-by-side' | 'policy' | 'tests';

export function DiffPolicyInspector({ candidate, policy, policyHash }: DiffPolicyInspectorProps) {
  const [tab, setTab] = useState<InspectorTab>('unified');

  const tabs: Array<{ id: InspectorTab; label: string }> = [
    { id: 'unified', label: 'Unified Diff' },
    { id: 'side-by-side', label: 'Side-by-Side' },
    { id: 'tests', label: 'Sandbox Tests' },
    { id: 'policy', label: 'OpenShell Policy' },
  ];

  return (
    <section className="panel-card flex flex-col rounded-xl p-4">
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <FileCode2 className="h-4 w-4 text-[#FFB800]" />
          <h2 className="text-xs font-bold tracking-[0.12em] text-white uppercase">
            Live Diff &amp; OpenShell Policy Inspector
          </h2>
          {candidate && (
            <span
              className={`rounded border px-1.5 py-0.5 font-mono text-[10px] font-bold uppercase ${
                candidate.status === 'promoted' || candidate.status === 'auto_promoted'
                  ? 'border-[#00E676]/45 bg-[#00E676]/12 text-[#00E676]'
                  : candidate.status === 'rejected'
                    ? 'border-[#FF2E55]/45 bg-[#FF2E55]/12 text-[#FF2E55]'
                    : 'border-[#FFB800]/45 bg-[#FFB800]/12 text-[#FFB800]'
              }`}
            >
              {candidate.fromVersion} → {candidate.toVersion} ({candidate.status})
            </span>
          )}
        </div>

        <div className="flex items-center gap-1 rounded-lg border border-white/10 bg-[#07090D] p-1 font-mono text-[11px]">
          {tabs.map((t) => (
            <button
              key={t.id}
              onClick={() => setTab(t.id)}
              className={`rounded px-2.5 py-1 transition ${
                tab === t.id
                  ? 'bg-[#00F0FF]/18 text-[#00F0FF] border border-[#00F0FF]/35'
                  : 'border border-transparent text-[#8B9BB4] hover:text-white'
              }`}
            >
              {t.label}
            </button>
          ))}
        </div>
      </div>

      {/* Candidate meta strip */}
      {candidate && tab !== 'policy' && (
        <div className="mb-3 flex flex-wrap items-center gap-3 rounded-lg border border-white/10 bg-[#07090D]/80 px-3 py-2 font-mono text-[11px]">
          <span className="text-[#00E676]">+{candidate.additions}</span>
          <span className="text-[#FF2E55]">-{candidate.deletions}</span>
          <span className="text-white/25">|</span>
          <span className="text-[#8B9BB4]">
            diffHash: <span className="text-[#00F0FF]">{candidate.diffHash.slice(0, 18)}…</span>
          </span>
          <span className="text-white/25">|</span>
          <span
            className={
              candidate.risk.score >= 55
                ? 'text-[#FF2E55]'
                : candidate.risk.score >= 35
                  ? 'text-[#FFB800]'
                  : 'text-[#00E676]'
            }
          >
            Risk: {candidate.risk.score}/100 ({candidate.risk.level.toUpperCase()})
          </span>
          <span className="text-white/25">|</span>
          <span className={candidate.adversarialCheck.passed ? 'text-[#00E676]' : 'text-[#FF2E55]'}>
            Adversarial: {candidate.adversarialCheck.passed ? 'CLEAN' : 'REJECTED'}
          </span>
          {typeof candidate.policyManifestSnapshot?.synthesisOrigin === 'string' && (
            <>
              <span className="text-white/25">|</span>
              <span className="text-[#00F0FF]">
                Source: {String(candidate.policyManifestSnapshot.synthesisOrigin)}
                {typeof candidate.policyManifestSnapshot?.model === 'string'
                  ? ` (${String(candidate.policyManifestSnapshot.model)})`
                  : ''}
              </span>
            </>
          )}
        </div>
      )}

      {/* Tab body */}
      <div className="max-h-[420px] min-h-[260px] overflow-auto rounded-lg border border-white/10 bg-[#05070B]">
        {tab === 'policy' ? (
          <div className="p-3">
            <div className="mb-2 flex flex-wrap items-center justify-between gap-2 font-mono text-[11px]">
              <span className="flex items-center gap-1.5 text-[#00F0FF]">
                <Shield className="h-3.5 w-3.5" />
                openshell.policy.json (default-deny • ro rootfs • broker-proxy)
              </span>
              <span className="text-[#8B9BB4]">sha256: {policyHash.slice(0, 20)}…</span>
            </div>
            <pre className="font-mono text-[11px] leading-relaxed text-[#CBD5E1]">
              {JSON.stringify(policy, null, 2)}
            </pre>
          </div>
        ) : !candidate ? (
          <div className="flex h-[260px] flex-col items-center justify-center gap-2 px-6 text-center text-sm text-[#8B9BB4]">
            <Code2 className="h-8 w-8 text-[#00F0FF]/50" />
            <p className="text-white">No Forge patch candidate yet</p>
            <p className="max-w-md text-xs">
              Click <span className="font-mono text-[#FFB800]">1. Inject Schema Drift</span> above to watch
              Forge catch the v2 crash, synthesize a zero-egress patch inside quarantine, and generate a
              SHA-256 bound diff here.
            </p>
          </div>
        ) : tab === 'unified' ? (
          <pre className="whitespace-pre-wrap break-words p-3 font-mono text-[11px] leading-relaxed">
            {candidate.unifiedDiff.split('\n').map((line, i) => {
              const cls = line.startsWith('+++') || line.startsWith('---')
                ? 'text-[#00F0FF] font-semibold'
                : line.startsWith('@@')
                  ? 'text-[#FFB800] bg-[#FFB800]/10 block -mx-3 px-3'
                  : line.startsWith('+')
                    ? 'text-[#00E676] bg-[#00E676]/10 block -mx-3 px-3'
                    : line.startsWith('-')
                      ? 'text-[#FF2E55] bg-[#FF2E55]/10 block -mx-3 px-3'
                      : 'text-[#94A3B8]';
              return (
                <span key={i} className={cls}>
                  {line}
                  {'\n'}
                </span>
              );
            })}
          </pre>
        ) : tab === 'side-by-side' ? (
          <div className="grid grid-cols-1 divide-y divide-white/10 lg:grid-cols-2 lg:divide-x lg:divide-y-0">
            <div className="p-3">
              <div className="mb-2 flex items-center justify-between font-mono text-[10px] uppercase">
                <span className="text-[#FF2E55]">Broken / Active ({candidate.fromVersion})</span>
                <span className="text-[#8B9BB4]">zero-egress ro</span>
              </div>
              <pre className="overflow-x-auto font-mono text-[10.5px] leading-relaxed text-[#E2E8F0]">
                {candidate.brokenSource}
              </pre>
            </div>
            <div className="p-3">
              <div className="mb-2 flex items-center justify-between font-mono text-[10px] uppercase">
                <span className="text-[#00E676]">Quarantine Patched ({candidate.toVersion})</span>
                <span className="text-[#00F0FF]">network-blocked vm</span>
              </div>
              <pre className="overflow-x-auto font-mono text-[10.5px] leading-relaxed text-[#E2E8F0]">
                {candidate.patchedSource}
              </pre>
            </div>
          </div>
        ) : (
          <div className="space-y-3 p-3">
            <div>
              <h3 className="mb-2 font-mono text-[11px] font-bold tracking-wider text-[#00F0FF] uppercase">
                Golden Contract Tests ({candidate.contractTests.filter((t) => t.passed).length}/
                {candidate.contractTests.length} passed)
              </h3>
              <div className="space-y-1.5">
                {candidate.contractTests.map((t) => (
                  <div
                    key={t.name}
                    className="flex flex-wrap items-center justify-between gap-2 rounded border border-white/10 bg-[#0C1017] px-3 py-2 font-mono text-[11px]"
                  >
                    <div className="flex items-center gap-2">
                      {t.passed ? (
                        <CheckCircle2 className="h-3.5 w-3.5 text-[#00E676]" />
                      ) : (
                        <XCircle className="h-3.5 w-3.5 text-[#FF2E55]" />
                      )}
                      <span className="text-white">{t.name}</span>
                      <span className="rounded bg-white/10 px-1.5 py-0.5 text-[9px] text-[#8B9BB4] uppercase">
                        {t.suite}
                      </span>
                    </div>
                    <div className="text-[#8B9BB4]">
                      {t.details} • {t.durationMs}ms (exit {t.exitCode})
                    </div>
                  </div>
                ))}
              </div>
            </div>

            <div className="rounded-lg border border-white/10 bg-[#0C1017] p-3 font-mono text-[11px]">
              <div className="flex items-center gap-2">
                <ShieldCheck
                  className={`h-4 w-4 ${candidate.adversarialCheck.passed ? 'text-[#00E676]' : 'text-[#FF2E55]'}`}
                />
                <span className="font-bold text-white uppercase">
                  Adversarial Injection &amp; Capability Scan
                </span>
                <span
                  className={`ml-auto rounded px-1.5 py-0.5 text-[10px] font-bold ${
                    candidate.adversarialCheck.passed
                      ? 'bg-[#00E676]/15 text-[#00E676]'
                      : 'bg-[#FF2E55]/15 text-[#FF2E55]'
                  }`}
                >
                  {candidate.adversarialCheck.passed ? 'PASSED' : 'BLOCKED'}
                </span>
              </div>
              <p className="mt-1.5 text-[#8B9BB4]">
                Scanned {candidate.adversarialCheck.scannedBytes} bytes • canary isolated:{' '}
                {String(candidate.adversarialCheck.canaryBlocked)} • findings:{' '}
                {candidate.adversarialCheck.findings.length}
              </p>
              {candidate.risk.reasons.length > 0 && (
                <ul className="mt-2 list-disc space-y-1 pl-4 text-[#FFB800]">
                  {candidate.risk.reasons.map((reason, idx) => (
                    <li key={idx}>{reason}</li>
                  ))}
                </ul>
              )}
            </div>
          </div>
        )}
      </div>
    </section>
  );
}
