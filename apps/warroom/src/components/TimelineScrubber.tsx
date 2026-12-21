'use client';

import { useEffect, useState } from 'react';
import { ChevronLeft, ChevronRight, Clock, Pause, Play } from 'lucide-react';
import type { IncidentRecord, TimelineStage } from '@/lib/types';

const CANONICAL_STAGES: Array<{ stage: TimelineStage; label: string }> = [
  { stage: 'inbound_event', label: 'Inbound Event' },
  { stage: 'policy_check', label: 'Policy Check' },
  { stage: 'memory_route', label: 'Memory / Route' },
  { stage: 'quarantine_forge', label: 'Quarantine Forge' },
  { stage: 'diff_gate', label: 'Diff Gate' },
  { stage: 'approval_lease', label: 'Approval Lease' },
  { stage: 'hot_swap', label: 'Hot-Swap' },
  { stage: 'hash_receipt', label: 'Hash Receipt' },
];

interface TimelineScrubberProps {
  incident: IncidentRecord | null;
}

export function TimelineScrubber({ incident }: TimelineScrubberProps) {
  const [activeIdx, setActiveIdx] = useState(0);
  const [playing, setPlaying] = useState(false);

  const steps = CANONICAL_STAGES.map(({ stage, label }) => {
    const found = incident?.timeline.find((s) => s.stage === stage);
    return (
      found ?? {
        stage,
        label,
        status: 'skipped' as const,
        summary: 'Stage not invoked for this incident.',
        timestamp: incident?.createdAt ?? '',
        latencyMs: null,
        receiptSeq: null,
      }
    );
  });

  useEffect(() => {
    setActiveIdx(0);
    setPlaying(false);
  }, [incident?.incidentId]);

  useEffect(() => {
    if (!playing) return;
    const id = setInterval(() => {
      setActiveIdx((prev) => {
        if (prev >= steps.length - 1) {
          setPlaying(false);
          return prev;
        }
        return prev + 1;
      });
    }, 900);
    return () => clearInterval(id);
  }, [playing, steps.length]);

  const currentStep = steps[activeIdx];

  const dotStyle = (status: string, selected: boolean) => {
    const ring = selected ? 'ring-2 ring-offset-2 ring-offset-[#0C1017] ring-[#00F0FF]' : '';
    switch (status) {
      case 'complete':
        return `border-[#00E676] bg-[#00E676]/25 text-[#00E676] ${ring}`;
      case 'blocked':
      case 'error':
        return `border-[#FF2E55] bg-[#FF2E55]/25 text-[#FF2E55] ${ring}`;
      case 'pending':
        return `border-[#FFB800] bg-[#FFB800]/25 text-[#FFB800] ${ring}`;
      default:
        return `border-white/20 bg-white/5 text-[#64748B] ${ring}`;
    }
  };

  return (
    <section className="panel-card rounded-xl p-4">
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <Clock className="h-4 w-4 text-[#00F0FF]" />
          <h2 className="text-xs font-bold tracking-[0.12em] text-white uppercase">
            Incident Timeline Scrubber
          </h2>
          {incident && (
            <span className="rounded bg-white/10 px-2 py-0.5 font-mono text-[10px] text-[#00F0FF]">
              {incident.incidentId} • {incident.status.toUpperCase()}
            </span>
          )}
        </div>
        <div className="flex items-center gap-1.5 font-mono text-[11px]">
          <button
            onClick={() => setActiveIdx((i) => Math.max(0, i - 1))}
            disabled={!incident || activeIdx === 0}
            className="rounded border border-white/15 bg-white/5 p-1 text-[#CBD5E1] hover:text-white disabled:opacity-35"
            aria-label="Previous step"
          >
            <ChevronLeft className="h-3.5 w-3.5" />
          </button>
          <button
            onClick={() => {
              if (activeIdx >= steps.length - 1) setActiveIdx(0);
              setPlaying((p) => !p);
            }}
            disabled={!incident}
            className="flex items-center gap-1 rounded border border-[#00F0FF]/40 bg-[#00F0FF]/10 px-2.5 py-1 text-[#00F0FF] hover:bg-[#00F0FF]/20 disabled:opacity-35"
          >
            {playing ? <Pause className="h-3 w-3" /> : <Play className="h-3 w-3" />}
            {playing ? 'PAUSE' : 'REPLAY'}
          </button>
          <button
            onClick={() => setActiveIdx((i) => Math.min(steps.length - 1, i + 1))}
            disabled={!incident || activeIdx === steps.length - 1}
            className="rounded border border-white/15 bg-white/5 p-1 text-[#CBD5E1] hover:text-white disabled:opacity-35"
            aria-label="Next step"
          >
            <ChevronRight className="h-3.5 w-3.5" />
          </button>
        </div>
      </div>

      {/* 8-stage stepper */}
      <div className="grid grid-cols-2 gap-2 sm:grid-cols-4 xl:grid-cols-8">
        {steps.map((step, idx) => (
          <button
            key={step.stage}
            onClick={() => {
              setPlaying(false);
              setActiveIdx(idx);
            }}
            className={`group flex flex-col items-start rounded-lg border px-2.5 py-2 text-left transition ${
              idx === activeIdx
                ? 'border-[#00F0FF]/60 bg-[#00F0FF]/10'
                : 'border-white/10 bg-[#07090D]/60 hover:border-white/25'
            }`}
          >
            <div className="flex w-full items-center justify-between gap-1">
              <span
                className={`flex h-5 w-5 items-center justify-center rounded-full border font-mono text-[10px] font-bold ${dotStyle(step.status, idx === activeIdx)}`}
              >
                {idx + 1}
              </span>
              {step.receiptSeq !== null && (
                <span className="font-mono text-[10px] text-[#8B9BB4]">#{step.receiptSeq}</span>
              )}
            </div>
            <span className="mt-1.5 text-[11px] font-semibold text-white">{step.label}</span>
            <span className="mt-0.5 font-mono text-[9px] uppercase tracking-wider text-[#8B9BB4]">
              {step.status}
              {step.latencyMs !== null ? ` • ${step.latencyMs}ms` : ''}
            </span>
          </button>
        ))}
      </div>

      {/* Range scrubber */}
      <div className="mt-3 flex items-center gap-3">
        <span className="font-mono text-[10px] text-[#8B9BB4] uppercase">Scrub</span>
        <input
          type="range"
          min={0}
          max={steps.length - 1}
          value={activeIdx}
          onChange={(e) => {
            setPlaying(false);
            setActiveIdx(Number(e.target.value));
          }}
          className="h-1.5 flex-1 cursor-pointer appearance-none rounded-full bg-white/15 accent-[#00F0FF]"
          aria-label="Scrub incident timeline"
        />
        <span className="font-mono text-[10px] tabular-nums text-[#00F0FF]">
          {activeIdx + 1} / {steps.length}
        </span>
      </div>

      {/* Active stage detail strip */}
      <div className="mt-3 flex flex-wrap items-center justify-between gap-2 rounded-lg border border-white/10 bg-[#07090D]/90 px-3 py-2.5 text-xs">
        <div className="flex items-center gap-2">
          <span className="rounded bg-white/10 px-1.5 py-0.5 font-mono text-[10px] font-bold text-[#00F0FF] uppercase">
            {currentStep.label}
          </span>
          <span className="text-[#E8EEF7]">{currentStep.summary}</span>
        </div>
        {incident?.headReceiptHash && (
          <span className="font-mono text-[10px] text-[#00E676]">
            HEAD {incident.headReceiptHash.slice(0, 14)}…
          </span>
        )}
      </div>
    </section>
  );
}
