import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import {
  FlightRecorderLedger,
  GENESIS_HASH,
  exportIncidentReplayJson,
  exportIncidentReplayTarGz,
  extractTarGz,
  verifyJsonlFile,
  verifyReplayJsonBundle,
} from '../src/index.js';

function withTempLedger(fn: (filePath: string, dir: string) => void): void {
  const dir = mkdtempSync(path.join(tmpdir(), 'aetherclaw-recorder-'));
  const filePath = path.join(dir, 'flight-recorder.jsonl');
  try {
    fn(filePath, dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

describe('Flight Recorder Hash-Chain Ledger', () => {
  it('appends prev_hash -> current_hash chain and passes verification', () => {
    withTempLedger((filePath) => {
      const ledger = new FlightRecorderLedger(filePath);
      const r1 = ledger.append({
        incidentId: 'inc_001',
        eventType: 'inbound_event',
        stage: 'inbound_event',
        actor: 'gateway',
        severity: 'info',
        summary: 'Received vendor invoice event',
        data: { vendor: 'NorthStar Workshop', invoiceId: 'INV-1001' },
      });
      const r2 = ledger.append({
        incidentId: 'inc_001',
        eventType: 'policy_check',
        stage: 'policy_check',
        actor: 'openshell',
        severity: 'verified',
        summary: 'Policy check passed',
        data: { rule: 'default-deny' },
      });

      assert.equal(r1.prev_hash, GENESIS_HASH);
      assert.equal(r2.prev_hash, r1.current_hash);
      assert.equal(r1.seq, 1);
      assert.equal(r2.seq, 2);

      const verification = ledger.verifyFromDisk();
      assert.equal(verification.valid, true);
      assert.equal(verification.totalEntries, 2);
      assert.equal(verification.headHash, r2.current_hash);
    });
  });

  it('catches tampered payload fields', () => {
    withTempLedger((filePath) => {
      const ledger = new FlightRecorderLedger(filePath);
      ledger.append({
        incidentId: 'inc_tamper',
        eventType: 'egress_blocked',
        stage: 'policy_check',
        actor: 'openshell',
        severity: 'critical',
        summary: 'Blocked wire transfer exfil',
        data: { amount: 48500 },
      });
      ledger.append({
        incidentId: 'inc_tamper',
        eventType: 'honeypot_analysis',
        stage: 'memory_route',
        actor: 'honeypot-deputy',
        severity: 'critical',
        summary: 'Classified as BEC invoice hijack',
        data: { riskScore: 96 },
      });

      // Mutate amount inside line 1
      const tampered = readFileSync(filePath, 'utf-8').replace('48500', '48');
      writeFileSync(filePath, tampered, 'utf-8');

      const result = verifyJsonlFile(filePath);
      assert.equal(result.valid, false);
      assert.ok(result.issues.some((i) => i.code === 'CURRENT_HASH_MISMATCH'));
    });
  });

  it('catches deleted and reordered entries', () => {
    withTempLedger((filePath) => {
      const ledger = new FlightRecorderLedger(filePath);
      for (let i = 1; i <= 3; i++) {
        ledger.append({
          incidentId: 'inc_seq',
          eventType: 'inbound_event',
          stage: 'inbound_event',
          actor: 'gateway',
          severity: 'info',
          summary: `Event ${i}`,
          data: { idx: i },
        });
      }

      const lines = readFileSync(filePath, 'utf-8').trim().split('\n');
      // Drop middle entry
      writeFileSync(filePath, [lines[0], lines[2]].join('\n') + '\n', 'utf-8');
      const deleted = verifyJsonlFile(filePath);
      assert.equal(deleted.valid, false);
      assert.ok(deleted.issues.some((i) => i.code === 'SEQUENCE_GAP'));
      assert.ok(deleted.issues.some((i) => i.code === 'PREV_HASH_MISMATCH'));

      // Reorder entries
      writeFileSync(filePath, [lines[1], lines[0], lines[2]].join('\n') + '\n', 'utf-8');
      const reordered = verifyJsonlFile(filePath);
      assert.equal(reordered.valid, false);
    });
  });

  it('exports deterministic .json and .tar.gz replay bundles', () => {
    withTempLedger((filePath) => {
      const ledger = new FlightRecorderLedger(filePath);
      ledger.append({
        incidentId: 'inc_export_1',
        eventType: 'inbound_event',
        stage: 'inbound_event',
        actor: 'gateway',
        severity: 'info',
        summary: 'Seed event',
        data: { ok: true },
      });

      const jsonBundle = exportIncidentReplayJson(ledger, 'inc_export_1', {
        title: 'Schema drift recovery',
      });
      assert.equal(verifyReplayJsonBundle(jsonBundle).valid, true);

      const { archive, filename, manifest } = exportIncidentReplayTarGz(ledger, 'inc_export_1', {
        title: 'Schema drift recovery',
      });
      assert.equal(filename, 'aetherclaw-replay-inc_export_1.tar.gz');
      assert.equal(manifest.entryCount, 1);

      const extracted = extractTarGz(archive);
      assert.ok(extracted.has('inc_export_1/manifest.json'));
      assert.ok(extracted.has('inc_export_1/receipts.jsonl'));
      assert.ok(extracted.has('inc_export_1/incident.json'));
      assert.ok(extracted.has('inc_export_1/verification.json'));
      assert.ok(extracted.has('inc_export_1/VERIFY.txt'));
    });
  });
});
