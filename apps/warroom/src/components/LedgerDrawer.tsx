'use client';

import { ArrowRight, Download, Link2, ShieldCheck, ShieldX } from 'lucide-react';
import type { ChainVerificationResult, ReceiptEntry } from '@/lib/types';

interface LedgerDrawerProps {
  receipts: ReceiptEntry[];
  verification: ChainVerificationResult | null;
  selectedIncidentId: string | null;
  onExportJson: () => void;
  onExportTarGz: () => void;
}

export function LedgerDrawer({
  receipts,
  verification,
  selectedIncidentId,
  onExportJson,
  onExportTarGz,
}: LedgerDrawerProps) {
  const ordered = [...receipts].reverse().slice(0, 40);

  return (
    <section className="panel-card rounded-xl p-4">
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <Link2 className="h-4 w-4 text-[#00E676]" />
          <h2 className="text-xs font-bold tracking-[0.12em] text-white uppercase">
            Flight-Recorder Ledger
          </h2>
          {verification && (
            <span
              className={`flex items-center gap-1 rounded border px-2 py-0.5 font-mono text-[10px] font-bold ${
                verification.valid
                  ? 'border-[#00E676]/45 bg-[#00E676]/12 text-[#00E676]'
                  : 'border-[#FF2E55]/45 bg-[#FF2E55]/12 text-[#FF2E55]'
              }`}
            >
              {verification.valid ? <ShieldCheck className="h-3 w-3" /> : <ShieldX className="h-3 w-3" />}
              {verification.valid ? `INTACT (${verification.totalEntries})` : 'CHAIN BROKEN'}
            </span>
          )}
        </div>

        <div className="flex items-center gap-1.5 font-mono text-[10px]">
          <button
            onClick={onExportJson}
            disabled={!selectedIncidentId}
            className="flex items-center gap-1 rounded border border-white/15 bg-white/5 px-2 py-1 text-[#CBD5E1] hover:border-[#00F0FF]/50 hover:text-white disabled:opacity-35"
          >
            <Download className="h-3 w-3 text-[#00F0FF]" />
            .json
          </button>
          <button
            onClick={onExportTarGz}
            disabled={!selectedIncidentId}
            className="flex items-center gap-1 rounded border border-[#00F0FF]/40 bg-[#00F0FF]/10 px-2 py-1 text-[#00F0FF] hover:bg-[#00F0FF]/20 disabled:opacity-35"
          >
            <Download className="h-3 w-3" />
            .tar.gz
          </button>
        </div>
      </div>

      <div className="max-h-[340px] space-y-1.5 overflow-auto pr-1">
        {ordered.map((r) => {
          const badgeColor =
            r.severity === 'critical'
              ? 'text-[#FF2E55] border-[#FF2E55]/40 bg-[#FF2E55]/10'
              : r.severity === 'warn'
                ? 'text-[#FFB800] border-[#FFB800]/40 bg-[#FFB800]/10'
                : r.severity === 'verified'
                  ? 'text-[#00E676] border-[#00E676]/40 bg-[#00E676]/10'
                  : 'text-[#00F0FF] border-[#00F0FF]/35 bg-[#00F0FF]/10';
          return (
            <div
              key={r.receiptId}
              className={`rounded-lg border px-2.5 py-2 font-mono text-[10.5px] ${
                selectedIncidentId && r.incidentId === selectedIncidentId
                  ? 'border-[#00F0FF]/40 bg-[#00F0FF]/[0.06]'
                  : 'border-white/10 bg-[#07090D]/80'
              }`}
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-1.5">
                  <span className="font-bold tabular-nums text-white">#{r.seq}</span>
                  <span className={`rounded border px-1.5 py-0.5 text-[9px] uppercase ${badgeColor}`}>
                    {r.eventType}
                  </span>
                  <span className="text-[#8B9BB4]">{r.actor}</span>
                </div>
                <div className="flex items-center gap-2 text-[9.5px] text-[#8B9BB4]">
                  {r.sandboxExitCode !== null && <span>{r.sandboxExitCode === 137 ? 'DENIED' : `exit:${r.sandboxExitCode}`}</span>}
                  {r.latencyMs !== null && <span>{r.latencyMs}ms</span>}
                </div>
              </div>
              <p className="mt-1 font-sans text-[11.5px] text-[#E2E8F0]">{r.summary}</p>
              <div className="mt-1 flex items-center gap-1.5 text-[9.5px] text-[#64748B]">
                <span>{r.prev_hash.slice(0, 10)}</span>
                <ArrowRight className="h-2.5 w-2.5 text-[#00F0FF]" />
                <span className="text-[#00E676]">{r.current_hash.slice(0, 10)}</span>
                {r.diffHash && (
                  <span className="ml-auto text-[#FFB800]">diff:{r.diffHash.slice(0, 8)}</span>
                )}
              </div>
            </div>
          );
        })}
      </div>
    </section>
  );
}
