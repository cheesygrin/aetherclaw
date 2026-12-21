'use client';

import { useEffect, useState } from 'react';
import { AlertTriangle, CheckCircle2, KeyRound, ShieldX, Timer, XCircle } from 'lucide-react';
import type { ApprovalLease } from '@/lib/types';
import { generateBrowserEd25519Keypair, signWithBrowserEd25519 } from '@/lib/webcrypto';
import { GATEWAY_URL } from '@/lib/ws-client';

interface LeaseModalProps {
  lease: ApprovalLease;
  busy: boolean;
  rejectionMessage: string | null;
  onSignKey: (role: 'operator' | 'authority') => void;
  onApproveAndHotSwap: () => void;
  onTestTamperedHash: () => void;
  onRevoke: () => void;
  onDismiss: () => void;
}

export function LeaseModal({
  lease,
  busy,
  rejectionMessage,
  onSignKey,
  onApproveAndHotSwap,
  onTestTamperedHash,
  onRevoke,
  onDismiss,
}: LeaseModalProps) {
  const [nowMs, setNowMs] = useState(() => Date.now());
  const [ed25519Badge, setEd25519Badge] = useState<string | null>(null);

  const handleOperatorEd25519Sign = async () => {
    const kp = await generateBrowserEd25519Keypair();
    if (!kp) {
      // Fallback for browsers without WebCrypto Ed25519
      onSignKey('operator');
      return;
    }
    const canonicalMessage = [
      'AETHERCLAW-2KEY-ED25519-V2',
      'operator',
      lease.leaseId,
      lease.action,
      lease.skillId,
      lease.diffHash,
      lease.policyHash,
      lease.nonce,
      lease.issuedAt,
      lease.expiresAt,
    ].join('|');
    const signatureBase64 = await signWithBrowserEd25519(kp.privateKey, canonicalMessage);
    const res = await fetch(`${GATEWAY_URL}/api/leases/${lease.leaseId}/sign-ed25519`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        keyId: kp.keyId,
        publicKeySpkiBase64: kp.publicKeySpkiBase64,
        canonicalMessage,
        signatureBase64,
        diffHash: lease.diffHash,
      }),
    });
    if (res.ok) {
      setEd25519Badge(`WebCrypto Ed25519 verified (${kp.keyId}) — private key stayed in browser`);
    } else {
      onSignKey('operator');
    }
  };

  useEffect(() => {
    const id = setInterval(() => setNowMs(Date.now()), 100);
    return () => clearInterval(id);
  }, []);

  const expiresMs = Date.parse(lease.expiresAt);
  const remainingMs = Math.max(0, expiresMs - nowMs);
  const remainingSec = remainingMs / 1000;
  const pct = Math.min(100, (remainingSec / lease.ttlSeconds) * 100);
  const isExpired = lease.status === 'expired' || (remainingMs <= 0 && (lease.status === 'pending' || lease.status === 'approved'));
  const isTerminal = lease.status === 'consumed' || lease.status === 'revoked' || isExpired;
  const isUrgent = remainingSec <= 15 && !isTerminal;

  const borderClass =
    lease.status === 'consumed'
      ? 'border-[#00E676]/55 glow-emerald'
      : isExpired || lease.status === 'revoked'
        ? 'border-[#FF2E55]/55 glow-crimson'
        : isUrgent
          ? 'border-[#FF2E55]/60 glow-crimson'
          : 'border-[#FFB800]/55 glow-amber';

  return (
    <section className={`panel-card rounded-xl border p-4 ${borderClass}`}>
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <div className="flex flex-wrap items-center gap-2">
            <KeyRound
              className={`h-4 w-4 ${
                lease.status === 'consumed'
                  ? 'text-[#00E676]'
                  : isExpired || lease.status === 'revoked'
                    ? 'text-[#FF2E55]'
                    : 'text-[#FFB800]'
              }`}
            />
            <span className="font-mono text-xs font-bold tracking-[0.12em] text-white uppercase">
              Two-Key Approval Lease
            </span>
            <code className="rounded bg-white/10 px-1.5 py-0.5 font-mono text-[11px] text-[#00F0FF]">
              {lease.leaseId}
            </code>
            <span
              className={`rounded border px-2 py-0.5 font-mono text-[10px] font-bold uppercase ${
                lease.status === 'consumed'
                  ? 'border-[#00E676]/45 bg-[#00E676]/15 text-[#00E676]'
                  : lease.status === 'approved'
                    ? 'border-[#00F0FF]/45 bg-[#00F0FF]/15 text-[#00F0FF]'
                    : isExpired || lease.status === 'revoked'
                      ? 'border-[#FF2E55]/45 bg-[#FF2E55]/15 text-[#FF2E55]'
                      : 'border-[#FFB800]/45 bg-[#FFB800]/15 text-[#FFB800]'
              }`}
            >
              {isExpired && lease.status !== 'consumed' ? 'EXPIRED' : lease.status}
            </span>
          </div>
          <p className="mt-1 text-xs text-[#CBD5E1]">{lease.summary}</p>
        </div>

        {/* Countdown readout */}
        <div className="flex items-center gap-3">
          <div className="flex items-center gap-2 rounded-lg border border-white/15 bg-[#07090D] px-3 py-1.5 font-mono">
            <Timer
              className={`h-4 w-4 ${
                lease.status === 'consumed'
                  ? 'text-[#00E676]'
                  : isUrgent || isExpired
                    ? 'text-[#FF2E55]'
                    : 'text-[#FFB800]'
              }`}
            />
            <span
              className={`text-lg font-bold tabular-nums ${
                lease.status === 'consumed'
                  ? 'text-[#00E676]'
                  : isUrgent || isExpired
                    ? 'text-[#FF2E55]'
                    : 'text-[#FFB800]'
              }`}
            >
              {lease.status === 'consumed' ? 'USED' : `${remainingSec.toFixed(1)}s`}
            </span>
          </div>
          {isTerminal && (
            <button
              onClick={onDismiss}
              className="rounded border border-white/15 px-2 py-1 font-mono text-[10px] text-[#8B9BB4] hover:text-white"
            >
              DISMISS
            </button>
          )}
        </div>
      </div>

      {/* Countdown progress bar */}
      <div className="mt-3 h-1.5 w-full overflow-hidden rounded-full bg-white/10">
        <div
          className={`h-full transition-all duration-100 ${
            lease.status === 'consumed'
              ? 'bg-[#00E676]'
              : isUrgent || isExpired
                ? 'bg-[#FF2E55]'
                : 'bg-[#FFB800]'
          }`}
          style={{ width: `${lease.status === 'consumed' ? 100 : pct}%` }}
        />
      </div>

      {/* Cryptographic bindings */}
      <div className="mt-3 grid grid-cols-1 gap-2 font-mono text-[11px] md:grid-cols-3">
        <div className="rounded-md border border-white/10 bg-[#07090D]/80 px-2.5 py-2">
          <div className="text-[10px] text-[#8B9BB4] uppercase">Bound SHA-256 diffHash</div>
          <div className="mt-0.5 truncate text-[#00F0FF]" title={lease.diffHash}>
            {lease.diffHash}
          </div>
        </div>
        <div className="rounded-md border border-white/10 bg-[#07090D]/80 px-2.5 py-2">
          <div className="text-[10px] text-[#8B9BB4] uppercase">Bound Policy Hash</div>
          <div className="mt-0.5 truncate text-[#CBD5E1]" title={lease.policyHash}>
            {lease.policyHash}
          </div>
        </div>
        <div className="rounded-md border border-white/10 bg-[#07090D]/80 px-2.5 py-2">
          <div className="text-[10px] text-[#8B9BB4] uppercase">Single-Use Nonce</div>
          <div className="mt-0.5 truncate text-[#FFB800]" title={lease.nonce}>
            {lease.nonce}
          </div>
        </div>
      </div>

      {/* Key slots + action buttons */}
      <div className="mt-3 flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2 font-mono text-[11px]">
          <button
            onClick={() => void handleOperatorEd25519Sign()}
            disabled={busy || isTerminal || Boolean(lease.signatures.operator)}
            className={`flex items-center gap-1.5 rounded-md border px-2.5 py-1.5 transition ${
              lease.signatures.operator
                ? 'border-[#00E676]/45 bg-[#00E676]/12 text-[#00E676]'
                : 'border-white/20 bg-white/5 text-white hover:border-[#00F0FF]/60'
            } disabled:opacity-75`}
          >
            {lease.signatures.operator ? <CheckCircle2 className="h-3.5 w-3.5" /> : <KeyRound className="h-3.5 w-3.5 text-[#FFB800]" />}
            Key 1: Operator Ed25519 {lease.signatures.operator ? '(Signed)' : '(Browser Sign)'}
          </button>
          <button
            onClick={() => onSignKey('authority')}
            disabled={busy || isTerminal || Boolean(lease.signatures.authority)}
            className={`flex items-center gap-1.5 rounded-md border px-2.5 py-1.5 transition ${
              lease.signatures.authority
                ? 'border-[#00E676]/45 bg-[#00E676]/12 text-[#00E676]'
                : 'border-white/20 bg-white/5 text-white hover:border-[#00F0FF]/60'
            } disabled:opacity-75`}
          >
            {lease.signatures.authority ? <CheckCircle2 className="h-3.5 w-3.5" /> : <KeyRound className="h-3.5 w-3.5 text-[#FFB800]" />}
            Key 2: Policy Auth {lease.signatures.authority ? '(Signed)' : '(Sign)'}
          </button>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {!isTerminal && (
            <>
              <button
                onClick={onTestTamperedHash}
                disabled={busy}
                className="flex items-center gap-1.5 rounded-md border border-[#FF2E55]/45 bg-[#FF2E55]/10 px-3 py-1.5 font-mono text-[11px] font-semibold text-[#FF2E55] transition hover:bg-[#FF2E55]/20 disabled:opacity-40"
              >
                <ShieldX className="h-3.5 w-3.5" />
                Test Tampered Hash
              </button>
              <button
                onClick={onRevoke}
                disabled={busy}
                className="flex items-center gap-1.5 rounded-md border border-white/15 bg-white/5 px-3 py-1.5 font-mono text-[11px] text-[#8B9BB4] transition hover:text-white disabled:opacity-40"
              >
                <XCircle className="h-3.5 w-3.5" />
                Revoke
              </button>
              <button
                onClick={onApproveAndHotSwap}
                disabled={busy}
                className="flex items-center gap-1.5 rounded-md border border-[#00E676]/65 bg-[#00E676]/20 px-4 py-1.5 font-mono text-xs font-bold tracking-wider text-[#00E676] uppercase transition hover:bg-[#00E676]/30 glow-emerald disabled:opacity-40"
              >
                <CheckCircle2 className="h-4 w-4" />
                Approve &amp; Hot-Swap
              </button>
            </>
          )}
        </div>
      </div>

      {ed25519Badge && (
        <div className="mt-3 flex items-center gap-2 rounded-md border border-[#00E676]/45 bg-[#00E676]/12 px-3 py-1.5 font-mono text-[11px] text-[#00E676]">
          <CheckCircle2 className="h-3.5 w-3.5 shrink-0" />
          <span>{ed25519Badge}</span>
        </div>
      )}

      {rejectionMessage && (
        <div className="mt-3 flex items-center gap-2 rounded-md border border-[#FF2E55]/50 bg-[#FF2E55]/12 px-3 py-2 font-mono text-xs text-[#FF2E55]">
          <AlertTriangle className="h-4 w-4 shrink-0" />
          <span>{rejectionMessage}</span>
        </div>
      )}
    </section>
  );
}
