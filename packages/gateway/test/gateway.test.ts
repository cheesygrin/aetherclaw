import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import { sha256Hex } from '@aetherclaw/policy';
import { AetherClawGateway, TieredModelRouter } from '../src/index.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const POLICY_PATH = path.resolve(__dirname, '../../../policy/openshell.policy.json');

function withTempGateway(
  fn: (gateway: AetherClawGateway, advanceClock: (ms: number) => void) => Promise<void>
): Promise<void> {
  const dir = mkdtempSync(path.join(tmpdir(), 'aetherclaw-gw-'));
  let clock = 1_766_275_200_000;
  const gateway = new AetherClawGateway({
    policyPath: POLICY_PATH,
    ledgerPath: path.join(dir, 'ledger.jsonl'),
    now: () => clock,
    router: new TieredModelRouter({ cloudApiKey: '', enableLocalProbe: false }),
  });

  return fn(gateway, (ms) => {
    clock += ms;
  }).finally(() => {
    rmSync(dir, { recursive: true, force: true });
  });
}

describe('AetherClaw Gateway End-to-End Integration', () => {
  it('runs normal workshop dispatch -> schema drift -> quarantine forge -> 60s two-key lease -> hot-swap', async () => {
    await withTempGateway(async (gateway, advanceClock) => {
      const normal = await gateway.ingestWorkshopEvent();
      assert.equal(normal.status, 'verified');
      assert.equal(normal.sandboxExitCode, 0);
      assert.ok(normal.parsedInvoice?.invoiceId.startsWith('INV-'));

      // Inject schema drift (v2 breaks v1 parser -> quarantine synthesis)
      const { incident, candidate } = await gateway.injectSchemaDrift();
      assert.equal(incident.status, 'awaiting_lease');
      assert.equal(incident.sandboxExitCode, 1);
      assert.equal(candidate.adversarialCheck.passed, true);
      assert.equal(candidate.contractTests.every((t) => t.passed), true);

      // Request 60s Two-Key Lease
      const lease = gateway.requestApprovalLease(candidate.candidateId);
      assert.equal(lease.ttlSeconds, 60);
      assert.equal(lease.diffHash, candidate.diffHash);

      // Mismatched hash MUST be rejected
      const badHashAttempt = gateway.approveAndHotSwap({
        leaseId: lease.leaseId,
        suppliedDiffHash: sha256Hex('evil-tampered-diff'),
        autoDualSign: true,
      });
      assert.equal(badHashAttempt.verification.valid, false);
      assert.equal(badHashAttempt.verification.code, 'DIFF_HASH_MISMATCH');

      // Dual-sign and hot-swap with exact diffHash
      const hbBefore = gateway.nextHeartbeat().heartbeatSeq;
      const promoted = gateway.approveAndHotSwap({
        leaseId: lease.leaseId,
        suppliedDiffHash: candidate.diffHash,
        autoDualSign: true,
      });
      const hbAfter = gateway.nextHeartbeat().heartbeatSeq;

      assert.equal(promoted.verification.valid, true);
      assert.equal(promoted.recoveryVerification.ok, true);
      assert.equal(promoted.recoveryVerification.invoiceId, 'INV-2026-2099');
      assert.equal(promoted.recoveryVerification.totalUsd, 1895.75);
      assert.equal(hbAfter, hbBefore + 1); // Zero heartbeat drops

      // Replaying consumed lease fails
      const replayAttempt = gateway.approveAndHotSwap({
        leaseId: lease.leaseId,
        suppliedDiffHash: candidate.diffHash,
        autoDualSign: false,
      });
      assert.equal(replayAttempt.verification.valid, false);
      assert.equal(replayAttempt.verification.code, 'LEASE_ALREADY_CONSUMED');

      // Expiring a fresh lease after 60s fails
      const expiringLease = gateway.requestApprovalLease(candidate.candidateId);
      advanceClock(61_000);
      const expiredAttempt = gateway.approveAndHotSwap({
        leaseId: expiringLease.leaseId,
        suppliedDiffHash: candidate.diffHash,
        autoDualSign: true,
      });
      assert.equal(expiredAttempt.verification.valid, false);
      assert.equal(expiredAttempt.verification.code, 'LEASE_EXPIRED');

      // Ledger hash chain remains valid throughout
      assert.equal(gateway.verifyLedger().valid, true);
    });
  });

  it('kills poisoned scam payload egress instantly and routes to read-only honeypot deputy', async () => {
    await withTempGateway(async (gateway) => {
      const scam = await gateway.injectPoisonedScamPayload('bec-wire-hijack');
      assert.equal(scam.status, 'blocked');
      assert.equal(scam.sandboxExitCode, 137);
      assert.ok(scam.killSwitchLatencyMs !== null && scam.killSwitchLatencyMs < 50);
      assert.equal(scam.honeypotReport?.classification, 'scam_hijack');
      assert.equal(scam.honeypotReport?.egressPermitted, false);
      assert.equal(scam.honeypotReport?.readOnlyIsolation, true);
      assert.ok((scam.honeypotReport?.indicators.length ?? 0) >= 3);

      // Replay export works cleanly in both formats
      const tar = gateway.exportReplay(scam.incidentId, 'tar.gz');
      assert.equal(tar.contentType, 'application/gzip');
      assert.ok(tar.body.length > 100);

      const json = gateway.exportReplay(scam.incidentId, 'json');
      assert.equal(json.contentType, 'application/json');
      assert.ok(json.body.length > 100);

      assert.equal(gateway.verifyLedger().valid, true);
    });
  });
});
