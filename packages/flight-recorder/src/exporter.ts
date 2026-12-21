import { sha256Hex } from '@aetherclaw/policy';
import { gunzipSync, gzipSync } from 'node:zlib';
import type { FlightRecorderLedger } from './ledger.js';
import { verifyEntries } from './ledger.js';
import type { ReplayBundleManifest, ReplayJsonBundle } from './types.js';

function encodeOctalField(value: number, length: number): Buffer {
  const str = value.toString(8).padStart(length - 1, '0') + '\0';
  return Buffer.from(str.slice(0, length), 'ascii');
}

function createTarHeader(name: string, size: number, mtimeSec = 1766275200): Buffer {
  const header = Buffer.alloc(512, 0);
  header.write(name.slice(0, 100), 0, 'utf-8');
  header.write('0000644\0', 100, 'ascii'); // mode
  header.write('0000000\0', 108, 'ascii'); // uid
  header.write('0000000\0', 116, 'ascii'); // gid
  encodeOctalField(size, 12).copy(header, 124); // size
  encodeOctalField(mtimeSec, 12).copy(header, 136); // deterministic mtime
  header.write('        ', 148, 'ascii'); // checksum placeholder
  header.write('0', 156, 'ascii'); // regular file
  header.write('ustar\0', 257, 'ascii'); // magic
  header.write('00', 263, 'ascii'); // version

  let checksum = 0;
  for (let i = 0; i < 512; i++) checksum += header[i];
  header.write(checksum.toString(8).padStart(6, '0') + '\0 ', 148, 'ascii');
  return header;
}

export function buildTarGz(files: Array<{ name: string; content: Buffer }>): Buffer {
  const blocks: Buffer[] = [];
  for (const file of files) {
    blocks.push(createTarHeader(file.name, file.content.length));
    blocks.push(file.content);
    const remainder = file.content.length % 512;
    if (remainder !== 0) {
      blocks.push(Buffer.alloc(512 - remainder, 0));
    }
  }
  // Two 512-byte zero blocks terminate a POSIX tar archive
  blocks.push(Buffer.alloc(1024, 0));
  return gzipSync(Buffer.concat(blocks), { level: 9 });
}

export function extractTarGz(archive: Buffer): Map<string, Buffer> {
  const raw = gunzipSync(archive);
  const files = new Map<string, Buffer>();
  let offset = 0;

  while (offset + 512 <= raw.length) {
    const header = raw.subarray(offset, offset + 512);
    if (header.every((b) => b === 0)) break;

    const nameEnd = header.indexOf(0, 0);
    const name = header.subarray(0, nameEnd === -1 ? 100 : Math.min(nameEnd, 100)).toString('utf-8');
    const sizeRaw = header.subarray(124, 136).toString('ascii').replace(/\0/g, '').trim();
    const size = parseInt(sizeRaw || '0', 8);

    offset += 512;
    const content = Buffer.from(raw.subarray(offset, offset + size));
    files.set(name, content);
    offset += Math.ceil(size / 512) * 512;
  }

  return files;
}

export function exportIncidentReplayJson(
  ledger: FlightRecorderLedger,
  incidentId: string,
  incidentSnapshot: Record<string, unknown> | null = null
): ReplayJsonBundle {
  const receipts = ledger.getEntriesByIncident(incidentId);
  const fullVerification = ledger.verifyFromDisk();
  const receiptJsonl = receipts.map((r) => JSON.stringify(r)).join('\n') + (receipts.length ? '\n' : '');
  const incidentJson = JSON.stringify(incidentSnapshot ?? {}, null, 2);

  const manifest: ReplayBundleManifest = {
    bundleFormat: 'aetherclaw-replay/v1',
    incidentId,
    exportedAt: new Date().toISOString(),
    entryCount: receipts.length,
    firstHash: receipts[0]?.current_hash ?? null,
    headHash: receipts[receipts.length - 1]?.current_hash ?? null,
    ledgerHeadHash: ledger.getHeadHash(),
    chainValid: fullVerification.valid,
    artifacts: [
      {
        name: 'receipts.jsonl',
        sha256: sha256Hex(receiptJsonl),
        bytes: Buffer.byteLength(receiptJsonl, 'utf-8'),
      },
      {
        name: 'incident.json',
        sha256: sha256Hex(incidentJson),
        bytes: Buffer.byteLength(incidentJson, 'utf-8'),
      },
    ],
  };

  return {
    manifest,
    incidentSnapshot,
    receipts,
    verification: fullVerification,
  };
}

export function exportIncidentReplayTarGz(
  ledger: FlightRecorderLedger,
  incidentId: string,
  incidentSnapshot: Record<string, unknown> | null = null
): { archive: Buffer; filename: string; manifest: ReplayBundleManifest } {
  const bundle = exportIncidentReplayJson(ledger, incidentId, incidentSnapshot);
  const receiptsJsonl = Buffer.from(
    bundle.receipts.map((r) => JSON.stringify(r)).join('\n') + (bundle.receipts.length ? '\n' : ''),
    'utf-8'
  );
  const incidentJson = Buffer.from(JSON.stringify(bundle.incidentSnapshot ?? {}, null, 2) + '\n', 'utf-8');
  const verificationJson = Buffer.from(JSON.stringify(bundle.verification, null, 2) + '\n', 'utf-8');
  const manifestJson = Buffer.from(JSON.stringify(bundle.manifest, null, 2) + '\n', 'utf-8');
  const readmeTxt = Buffer.from(
    [
      'AETHERCLAW Deterministic Replay Bundle',
      `Incident ID: ${incidentId}`,
      `Format: ${bundle.manifest.bundleFormat}`,
      `Receipts: ${bundle.manifest.entryCount}`,
      `Ledger Valid: ${bundle.verification.valid}`,
      `Head Hash: ${bundle.manifest.headHash ?? 'none'}`,
      '',
      'Offline Verification:',
      '  python3 scripts/verify_policy.py packages/policy/openshell.policy.json --ledger receipts.jsonl',
      '',
    ].join('\n'),
    'utf-8'
  );

  const safeId = incidentId.replace(/[^A-Za-z0-9_-]/g, '_');
  const archive = buildTarGz([
    { name: `${safeId}/manifest.json`, content: manifestJson },
    { name: `${safeId}/receipts.jsonl`, content: receiptsJsonl },
    { name: `${safeId}/incident.json`, content: incidentJson },
    { name: `${safeId}/verification.json`, content: verificationJson },
    { name: `${safeId}/VERIFY.txt`, content: readmeTxt },
  ]);

  return {
    archive,
    filename: `aetherclaw-replay-${safeId}.tar.gz`,
    manifest: bundle.manifest,
  };
}

export function verifyReplayJsonBundle(bundle: ReplayJsonBundle): {
  valid: boolean;
  reason: string;
} {
  if (bundle.manifest.bundleFormat !== 'aetherclaw-replay/v1') {
    return { valid: false, reason: 'Unsupported replay bundle format' };
  }
  const receiptsText =
    bundle.receipts.map((r) => JSON.stringify(r)).join('\n') + (bundle.receipts.length ? '\n' : '');
  const expectedArtifact = bundle.manifest.artifacts.find((a) => a.name === 'receipts.jsonl');
  if (!expectedArtifact || sha256Hex(receiptsText) !== expectedArtifact.sha256) {
    return { valid: false, reason: 'Replay receipts.jsonl checksum mismatch' };
  }
  if (bundle.receipts.length > 0 && bundle.receipts[0].seq === 1) {
    const check = verifyEntries(bundle.receipts);
    if (!check.valid) {
      return { valid: false, reason: check.issues[0]?.message ?? 'Receipt chain invalid' };
    }
  }
  return { valid: true, reason: `Verified ${bundle.receipts.length} receipts cleanly` };
}
