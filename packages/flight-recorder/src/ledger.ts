import { createHash } from 'node:crypto';
import { appendFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';
import { canonicalJson } from '@aetherclaw/policy';
import type {
  ChainVerificationIssue,
  ChainVerificationResult,
  ReceiptEntry,
  ReceiptPayloadInput,
} from './types.js';

export const GENESIS_HASH = '0'.repeat(64);

export function computeReceiptHash(entry: Omit<ReceiptEntry, 'current_hash'>): string {
  return createHash('sha256').update(canonicalJson(entry)).digest('hex');
}

export class FlightRecorderLedger {
  private readonly filePath: string;
  private readonly entries: ReceiptEntry[] = [];
  private headHash = GENESIS_HASH;
  private nextSeq = 1;

  constructor(filePath: string) {
    this.filePath = filePath;
    mkdirSync(dirname(filePath), { recursive: true });
    if (existsSync(filePath)) {
      this.reload();
    } else {
      writeFileSync(filePath, '', 'utf-8');
    }
  }

  getFilePath(): string {
    return this.filePath;
  }

  getHeadHash(): string {
    return this.headHash;
  }

  getEntryCount(): number {
    return this.entries.length;
  }

  getEntries(): ReceiptEntry[] {
    return this.entries.map((e) => structuredClone(e));
  }

  getEntriesByIncident(incidentId: string): ReceiptEntry[] {
    return this.entries
      .filter((e) => e.incidentId === incidentId)
      .map((e) => structuredClone(e));
  }

  getRecentEntries(limit = 100): ReceiptEntry[] {
    return this.entries.slice(-limit).map((e) => structuredClone(e));
  }

  append(input: ReceiptPayloadInput): ReceiptEntry {
    const seq = this.nextSeq++;
    const timestamp = input.timestamp ?? new Date().toISOString();
    const body: Omit<ReceiptEntry, 'current_hash'> = {
      seq,
      receiptId: `rcpt_${String(seq).padStart(6, '0')}_${this.headHash.slice(0, 8)}`,
      incidentId: input.incidentId,
      eventType: input.eventType,
      stage: input.stage,
      actor: input.actor,
      severity: input.severity,
      summary: input.summary,
      data: input.data,
      policyHash: input.policyHash ?? null,
      diffHash: input.diffHash ?? null,
      sandboxExitCode: input.sandboxExitCode ?? null,
      latencyMs: input.latencyMs ?? null,
      timestamp,
      prev_hash: this.headHash,
    };

    const current_hash = computeReceiptHash(body);
    const entry: ReceiptEntry = { ...body, current_hash };

    appendFileSync(this.filePath, JSON.stringify(entry) + '\n', 'utf-8');
    this.entries.push(entry);
    this.headHash = current_hash;
    return structuredClone(entry);
  }

  verifyFromDisk(): ChainVerificationResult {
    return verifyJsonlFile(this.filePath);
  }

  reload(): void {
    this.entries.length = 0;
    this.headHash = GENESIS_HASH;
    this.nextSeq = 1;
    const raw = readFileSync(this.filePath, 'utf-8');
    const lines = raw.split('\n').filter((line) => line.trim().length > 0);
    for (const line of lines) {
      const parsed = JSON.parse(line) as ReceiptEntry;
      this.entries.push(parsed);
      this.headHash = parsed.current_hash;
      this.nextSeq = parsed.seq + 1;
    }
  }
}

export function verifyEntries(entries: ReceiptEntry[]): ChainVerificationResult {
  const issues: ChainVerificationIssue[] = [];
  let expectedPrevHash = GENESIS_HASH;
  let expectedSeq = 1;

  for (let idx = 0; idx < entries.length; idx++) {
    const lineNum = idx + 1;
    const entry = entries[idx];

    if (
      typeof entry.seq !== 'number' ||
      typeof entry.prev_hash !== 'string' ||
      typeof entry.current_hash !== 'string' ||
      typeof entry.incidentId !== 'string' ||
      typeof entry.eventType !== 'string'
    ) {
      issues.push({
        seq: typeof entry.seq === 'number' ? entry.seq : null,
        line: lineNum,
        code: 'MISSING_FIELD',
        message: `Line ${lineNum} is missing required hash-chain receipt fields`,
      });
      continue;
    }

    if (entry.seq !== expectedSeq) {
      issues.push({
        seq: entry.seq,
        line: lineNum,
        code: 'SEQUENCE_GAP',
        message: `Expected sequence ${expectedSeq}, found ${entry.seq} (possible deletion or reorder)`,
      });
    }

    if (entry.prev_hash !== expectedPrevHash) {
      issues.push({
        seq: entry.seq,
        line: lineNum,
        code: 'PREV_HASH_MISMATCH',
        message: `Broken chain link at seq ${entry.seq}: expected prev_hash ${expectedPrevHash.slice(0, 12)}…, found ${entry.prev_hash.slice(0, 12)}…`,
      });
    }

    const { current_hash, ...rest } = entry;
    const recomputed = computeReceiptHash(rest);
    if (recomputed !== current_hash) {
      issues.push({
        seq: entry.seq,
        line: lineNum,
        code: 'CURRENT_HASH_MISMATCH',
        message: `Tampered payload at seq ${entry.seq}: recomputed hash ${recomputed.slice(0, 12)}… !== recorded ${current_hash.slice(0, 12)}…`,
      });
    }

    expectedPrevHash = current_hash;
    expectedSeq = entry.seq + 1;
  }

  return {
    valid: issues.length === 0,
    totalEntries: entries.length,
    genesisHash: GENESIS_HASH,
    headHash: entries.length > 0 ? entries[entries.length - 1].current_hash : GENESIS_HASH,
    checkedAt: new Date().toISOString(),
    issues,
  };
}

export function verifyJsonlFile(filePath: string): ChainVerificationResult {
  const issues: ChainVerificationIssue[] = [];
  const raw = readFileSync(filePath, 'utf-8');
  const lines = raw.split('\n').filter((line) => line.trim().length > 0);
  const parsed: ReceiptEntry[] = [];

  for (let i = 0; i < lines.length; i++) {
    try {
      parsed.push(JSON.parse(lines[i]) as ReceiptEntry);
    } catch {
      issues.push({
        seq: null,
        line: i + 1,
        code: 'INVALID_JSON',
        message: `Line ${i + 1} is not valid JSON`,
      });
    }
  }

  const result = verifyEntries(parsed);
  if (issues.length > 0) {
    result.issues.unshift(...issues);
    result.valid = false;
  }
  return result;
}
