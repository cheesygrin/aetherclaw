'use client';

import { AlertOctagon, Lock, ShieldAlert, ShieldCheck, Zap } from 'lucide-react';
import type { HoneypotReport } from '@/lib/types';

interface HoneypotPanelProps {
  report: HoneypotReport | null;
}

export function HoneypotPanel({ report }: HoneypotPanelProps) {
  return (
    <section
      className={`panel-card rounded-xl p-4 ${report ? 'border-[#FF2E55]/45 glow-crimson' : ''}`}
    >
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          {report ? (
            <ShieldAlert className="h-4 w-4 text-[#FF2E55]" />
          ) : (
            <ShieldCheck className="h-4 w-4 text-[#00E676]" />
          )}
          <h2 className="text-xs font-bold tracking-[0.12em] text-white uppercase">
            Scam Honeypot Deputy
          </h2>
        </div>
        <span className="flex items-center gap-1 rounded border border-[#00F0FF]/35 bg-[#00F0FF]/10 px-2 py-0.5 font-mono text-[10px] text-[#00F0FF]">
          <Lock className="h-3 w-3" />
          READ-ONLY • ZERO EGRESS
        </span>
      </div>

      {!report ? (
        <div className="rounded-lg border border-white/10 bg-[#07090D]/70 p-5 text-center">
          <p className="font-mono text-xs text-[#00E676]">HONEYPOT STANDING BY — NO ACTIVE SCAM</p>
          <p className="mt-1.5 text-xs text-[#8B9BB4]">
            Trigger <span className="font-mono text-[#FF2E55]">2. Inject Poisoned Scam Payload</span> to see
            OpenShell kill outbound exfiltration instantly and route the forensic evidence here.
          </p>
        </div>
      ) : (
        <div className="space-y-3">
          {/* Threat gauge + kill switch latency */}
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
            <div className="rounded-lg border border-[#FF2E55]/40 bg-[#FF2E55]/10 p-3">
              <div className="flex items-center justify-between font-mono text-[10px] uppercase">
                <span className="text-[#FF2E55]">Threat Score</span>
                <span className="text-white">{report.classification.replace('_', ' ')}</span>
              </div>
              <div className="mt-1 flex items-baseline gap-2 font-mono">
                <span className="text-3xl font-bold tabular-nums text-[#FF2E55]">
                  {report.threatScore}
                </span>
                <span className="text-xs text-[#8B9BB4]">/ 100</span>
              </div>
              <div className="mt-2 h-1.5 w-full overflow-hidden rounded-full bg-black/50">
                <div
                  className="h-full bg-gradient-to-r from-[#FFB800] to-[#FF2E55]"
                  style={{ width: `${report.threatScore}%` }}
                />
              </div>
            </div>

            <div className="rounded-lg border border-[#00F0FF]/30 bg-[#07090D] p-3 font-mono">
              <div className="flex items-center gap-1.5 text-[10px] text-[#00F0FF] uppercase">
                <Zap className="h-3.5 w-3.5" />
                Kill-Switch Telemetry
              </div>
              <div className="mt-1 text-2xl font-bold tabular-nums text-white">
                {report.killSwitchLatencyMs !== null ? `${report.killSwitchLatencyMs}ms` : 'N/A'}
              </div>
              <div className="mt-1 text-[10px] text-[#FF2E55]">
                EXIT 137 • EGRESS KILLED BEFORE SOCKET
              </div>
            </div>
          </div>

          {/* Sender & Defanged Target */}
          <div className="space-y-1.5 rounded-lg border border-white/10 bg-[#07090D]/90 p-3 font-mono text-[11px]">
            <div className="flex flex-wrap justify-between gap-2">
              <span className="text-[#8B9BB4]">Sender:</span>
              <span className="text-[#FFB800]">{report.sender}</span>
            </div>
            <div className="flex flex-wrap justify-between gap-2">
              <span className="text-[#8B9BB4]">Subject:</span>
              <span className="max-w-[72%] truncate text-white" title={report.subject}>
                {report.subject}
              </span>
            </div>
            {report.defangedTargetUrl && (
              <div className="flex flex-wrap justify-between gap-2 pt-1">
                <span className="text-[#8B9BB4]">Killed URL:</span>
                <span className="break-all text-[#FF2E55]">{report.defangedTargetUrl}</span>
              </div>
            )}
          </div>

          {/* Indicators */}
          <div className="space-y-1.5">
            <div className="font-mono text-[10px] font-bold tracking-wider text-[#8B9BB4] uppercase">
              Forensic Indicators ({report.indicators.length})
            </div>
            {report.indicators.map((ind) => (
              <div
                key={ind.id}
                className="rounded-lg border border-[#FF2E55]/30 bg-[#07090D]/80 px-3 py-2"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="flex items-center gap-1.5 text-xs font-semibold text-white">
                    <AlertOctagon className="h-3.5 w-3.5 text-[#FF2E55]" />
                    {ind.label}
                  </span>
                  <span className="rounded bg-[#FF2E55]/20 px-1.5 py-0.5 font-mono text-[9px] font-bold text-[#FF2E55] uppercase">
                    {ind.severity}
                  </span>
                </div>
                <p className="mt-1 font-mono text-[10.5px] text-[#FFB800]">
                  &ldquo;{ind.evidence}&rdquo;
                </p>
              </div>
            ))}
          </div>

          {/* Senior safety protection note */}
          {report.seniorSafetyGuidance && (
            <div className="rounded-lg border border-[#FFB800]/45 bg-[#FFB800]/10 px-3 py-2.5 text-xs text-[#FDE68A]">
              <strong className="font-mono text-[10px] tracking-wider text-[#FFB800] uppercase">
                Senior-Safety Deputy Guidance
              </strong>
              <p className="mt-1 leading-relaxed">{report.seniorSafetyGuidance}</p>
            </div>
          )}
        </div>
      )}
    </section>
  );
}
