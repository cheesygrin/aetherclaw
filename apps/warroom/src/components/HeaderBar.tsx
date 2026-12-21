'use client';

import { Activity, Cpu, Lock, ShieldAlert, ShieldCheck, Wifi, WifiOff } from 'lucide-react';
import type { HeartbeatSnapshot } from '@/lib/types';

interface HeaderBarProps {
  heartbeat: HeartbeatSnapshot | null;
  connected: boolean;
  pulseHistory: number[];
}

function formatUptime(ms: number): string {
  const totalSec = Math.floor(ms / 1000);
  const min = Math.floor(totalSec / 60);
  const sec = totalSec % 60;
  return `${String(min).padStart(2, '0')}:${String(sec).padStart(2, '0')}`;
}

export function HeaderBar({ heartbeat, connected, pulseHistory }: HeaderBarProps) {
  const isPatched = heartbeat?.activeSkillVersion?.includes('patched');
  const statusColor =
    !connected || !heartbeat
      ? 'text-[#FF2E55] border-[#FF2E55]/40 bg-[#FF2E55]/10'
      : heartbeat.status === 'alert'
        ? 'text-[#FFB800] border-[#FFB800]/40 bg-[#FFB800]/10'
        : heartbeat.status === 'degraded'
          ? 'text-[#FF2E55] border-[#FF2E55]/40 bg-[#FF2E55]/10'
          : 'text-[#00F0FF] border-[#00F0FF]/35 bg-[#00F0FF]/10';

  const sparkMax = Math.max(20, ...pulseHistory, 1);

  return (
    <header className="panel-card sticky top-0 z-30 border-b border-white/10 px-4 py-3 backdrop-blur-md">
      <div className="mx-auto flex max-w-[1600px] flex-wrap items-center justify-between gap-3">
        {/* Brand mark */}
        <div className="flex items-center gap-3">
          <div className="flex h-10 w-10 items-center justify-center rounded-lg border border-[#00F0FF]/45 bg-[#00F0FF]/10 glow-cyan">
            <svg viewBox="0 0 24 24" className="h-5 w-5 text-[#00F0FF]" fill="none" stroke="currentColor" strokeWidth="1.9">
              <path d="M12 2L4 5.5v6.2c0 5 3.4 9.2 8 10.3 4.6-1.1 8-5.3 8-10.3V5.5L12 2z" />
              <path d="M8.5 12.2l2.3 2.3 4.8-4.9" stroke="#00E676" strokeWidth="2.1" />
            </svg>
          </div>
          <div>
            <div className="flex items-center gap-2">
              <h1 className="text-base font-bold tracking-[0.14em] text-white">AETHERCLAW</h1>
              <span className="rounded border border-[#00F0FF]/35 bg-[#00F0FF]/10 px-1.5 py-0.5 font-mono text-[10px] font-semibold tracking-wider text-[#00F0FF]">
                OPENSHELL
              </span>
              <span className="hidden rounded border border-white/15 bg-white/5 px-1.5 py-0.5 font-mono text-[10px] text-[#8B9BB4] sm:inline">
                ROUND 2 WAR-ROOM
              </span>
            </div>
            <p className="text-[11px] text-[#8B9BB4]">
              Workshop Wonders Dispatch Monitor • Scam-Proof Deputy • Default-Deny Egress
            </p>
          </div>
        </div>

        {/* Live telemetry pills */}
        <div className="flex flex-wrap items-center gap-2 font-mono text-[11px]">
          {/* WebSocket Heartbeat */}
          <div className={`flex items-center gap-2 rounded-md border px-2.5 py-1.5 ${statusColor}`}>
            {connected ? <Wifi className="h-3.5 w-3.5" /> : <WifiOff className="h-3.5 w-3.5" />}
            <span className="relative flex h-2 w-2">
              <span
                className={`absolute inline-flex h-full w-full rounded-full ${connected ? 'animate-pulse-dot bg-[#00F0FF]' : 'bg-[#FF2E55]'}`}
              />
            </span>
            <span className="tabular-nums">
              HB #{heartbeat?.heartbeatSeq ?? 0}
            </span>
            <span className="hidden text-[#8B9BB4] md:inline">
              {heartbeat ? formatUptime(heartbeat.uptimeMs) : '--:--'}
            </span>
            <svg viewBox="0 0 60 16" className="hidden h-4 w-14 sm:block" aria-hidden="true">
              <polyline
                fill="none"
                stroke={connected ? '#00F0FF' : '#FF2E55'}
                strokeWidth="1.6"
                points={
                  pulseHistory.length > 1
                    ? pulseHistory
                        .map((v, i) => {
                          const x = (i / (pulseHistory.length - 1)) * 58 + 1;
                          const y = 14 - (Math.min(v, sparkMax) / sparkMax) * 11;
                          return `${x.toFixed(1)},${y.toFixed(1)}`;
                        })
                        .join(' ')
                    : '1,10 15,10 22,3 28,14 34,8 59,8'
                }
              />
            </svg>
          </div>

          {/* Active Skill Version */}
          <div
            className={`flex items-center gap-1.5 rounded-md border px-2.5 py-1.5 ${
              isPatched
                ? 'border-[#00E676]/45 bg-[#00E676]/10 text-[#00E676] glow-emerald'
                : 'border-white/15 bg-white/5 text-[#E8EEF7]'
            }`}
          >
            <Activity className="h-3.5 w-3.5" />
            <span>parser@{heartbeat?.activeSkillVersion ?? '1.0.0'}</span>
          </div>

          {/* Quarantine / Leases / Blocked counters */}
          <div className="flex items-center gap-1.5 rounded-md border border-[#FFB800]/35 bg-[#FFB800]/10 px-2.5 py-1.5 text-[#FFB800]">
            <Lock className="h-3.5 w-3.5" />
            <span className="tabular-nums">Q:{heartbeat?.quarantineCount ?? 0}</span>
            <span className="opacity-40">|</span>
            <span className="tabular-nums">L:{heartbeat?.activeLeasesCount ?? 0}</span>
          </div>

          <div className="flex items-center gap-1.5 rounded-md border border-[#FF2E55]/35 bg-[#FF2E55]/10 px-2.5 py-1.5 text-[#FF2E55]">
            <ShieldAlert className="h-3.5 w-3.5" />
            <span className="tabular-nums">BLK:{heartbeat?.blockedCount ?? 0}</span>
          </div>

          {/* Model Tier */}
          <div className="hidden items-center gap-1.5 rounded-md border border-white/15 bg-white/5 px-2.5 py-1.5 text-[#CBD5E1] xl:flex">
            <Cpu className="h-3.5 w-3.5 text-[#00F0FF]" />
            <span>{heartbeat?.routerActiveTier ?? 'deterministic-local'}</span>
          </div>

          {/* Ledger Integrity */}
          <div
            className={`flex items-center gap-1.5 rounded-md border px-2.5 py-1.5 ${
              heartbeat?.ledgerValid !== false
                ? 'border-[#00E676]/40 bg-[#00E676]/10 text-[#00E676]'
                : 'border-[#FF2E55]/50 bg-[#FF2E55]/15 text-[#FF2E55]'
            }`}
          >
            <ShieldCheck className="h-3.5 w-3.5" />
            <span className="tabular-nums">
              {heartbeat?.ledgerValid !== false ? 'CHAIN OK' : 'TAMPERED'} ({heartbeat?.ledgerEntryCount ?? 0})
            </span>
          </div>
        </div>
      </div>
    </header>
  );
}
