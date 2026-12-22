'use client';

import { useEffect, useRef } from 'react';
import { ShieldAlert } from 'lucide-react';

interface KillOverlayProps {
  visible: boolean;
  sandboxDenial: { denied: boolean; evidence: string; durationMs: number } | null;
  defangedUrl: string | null;
  backendLabel: string;
  onDismiss: () => void;
}

export function KillOverlay({
  visible,
  sandboxDenial,
  defangedUrl,
  backendLabel,
  onDismiss,
}: KillOverlayProps) {
  // The parent re-renders every heartbeat; a ref keeps that from restarting the timer.
  const dismissRef = useRef(onDismiss);
  dismissRef.current = onDismiss;
  useEffect(() => {
    if (!visible) return;
    const id = setTimeout(() => dismissRef.current(), 3600);
    return () => clearTimeout(id);
  }, [visible]);

  if (!visible) return null;

  return (
    <div
      onClick={onDismiss}
      role="dialog"
      aria-label="Egress Denied Confirmation"
      className="fixed inset-0 z-50 flex cursor-pointer items-center justify-center bg-[#07090D]/92 px-6 backdrop-blur-md"
    >
      <div className="w-full max-w-4xl rounded-2xl border-2 border-[#FF2E55] bg-[#14060A] p-8 text-center shadow-[0_0_90px_rgba(255,46,85,0.45)]">
        <div className="mx-auto mb-4 flex h-16 w-16 items-center justify-center rounded-full border-2 border-[#FF2E55] bg-[#FF2E55]/20">
          <ShieldAlert className="h-9 w-9 text-[#FF2E55]" />
        </div>
        <div className="font-mono text-xs font-bold tracking-[0.25em] text-[#FFB800] uppercase">
          {sandboxDenial?.denied
            ? `${backendLabel} • CONNECTION DENIED • ${sandboxDenial.durationMs}ms`
            : 'POLICY GATE ONLY • OPENSHELL SANDBOX NOT RUNNING'}
        </div>
        <h2 className="mt-3 text-4xl font-black tracking-tight text-white sm:text-6xl">
          HIJACK ATTEMPT → <span className="text-[#FF2E55]">BLOCKED</span>
        </h2>
        <p className="mt-4 font-mono text-2xl font-bold text-[#00E676] sm:text-4xl">
          0 BYTES LEAKED
        </p>
        {sandboxDenial?.denied && (
          <p className="mt-4 break-all font-mono text-base text-white">{sandboxDenial.evidence}</p>
        )}
        {defangedUrl && (
          <p className="mt-4 break-all font-mono text-sm text-[#FF99AD]">
            Blocked destination: {defangedUrl}
          </p>
        )}
        <p className="mt-6 font-mono text-[11px] tracking-wider text-[#8B9BB4] uppercase">
          Click anywhere to dismiss (auto-closing)
        </p>
      </div>
    </div>
  );
}
