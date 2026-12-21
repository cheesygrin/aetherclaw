import { createHash } from 'node:crypto';
import type { UnifiedDiffResult } from './types.js';

export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return '[' + value.map((item) => canonicalJson(item)).join(',') + ']';
  }
  const entries = Object.entries(value as Record<string, unknown>)
    .filter(([, v]) => v !== undefined)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  return (
    '{' +
    entries.map(([k, v]) => `${JSON.stringify(k)}:${canonicalJson(v)}`).join(',') +
    '}'
  );
}

export function sha256Hex(input: string | Buffer): string {
  return createHash('sha256').update(input).digest('hex');
}

export function hashCanonicalObject(value: unknown): string {
  return sha256Hex(canonicalJson(value));
}

type EditOp = { type: 'equal' | 'insert' | 'delete'; text: string };

function computeLineDiff(beforeLines: string[], afterLines: string[]): EditOp[] {
  const n = beforeLines.length;
  const m = afterLines.length;
  const dp: number[][] = Array.from({ length: n + 1 }, () => new Array<number>(m + 1).fill(0));

  for (let i = n - 1; i >= 0; i--) {
    for (let j = m - 1; j >= 0; j--) {
      if (beforeLines[i] === afterLines[j]) {
        dp[i][j] = dp[i + 1][j + 1] + 1;
      } else {
        dp[i][j] = Math.max(dp[i + 1][j], dp[i][j + 1]);
      }
    }
  }

  const ops: EditOp[] = [];
  let i = 0;
  let j = 0;
  while (i < n && j < m) {
    if (beforeLines[i] === afterLines[j]) {
      ops.push({ type: 'equal', text: beforeLines[i] });
      i++;
      j++;
    } else if (dp[i + 1][j] >= dp[i][j + 1]) {
      ops.push({ type: 'delete', text: beforeLines[i] });
      i++;
    } else {
      ops.push({ type: 'insert', text: afterLines[j] });
      j++;
    }
  }
  while (i < n) {
    ops.push({ type: 'delete', text: beforeLines[i++] });
  }
  while (j < m) {
    ops.push({ type: 'insert', text: afterLines[j++] });
  }
  return ops;
}

export function createUnifiedDiff(
  beforeLabel: string,
  afterLabel: string,
  beforeSource: string,
  afterSource: string,
  contextLines = 3
): UnifiedDiffResult {
  const beforeLines = beforeSource.replace(/\r\n/g, '\n').split('\n');
  const afterLines = afterSource.replace(/\r\n/g, '\n').split('\n');
  const ops = computeLineDiff(beforeLines, afterLines);

  let additions = 0;
  let deletions = 0;
  const lines: string[] = [`--- a/${beforeLabel}`, `+++ b/${afterLabel}`];

  const changedIndices = ops
    .map((op, idx) => (op.type !== 'equal' ? idx : -1))
    .filter((idx) => idx !== -1);

  if (changedIndices.length === 0) {
    const diff = lines.join('\n') + '\n';
    return {
      diff,
      diffHash: sha256Hex(diff),
      additions: 0,
      deletions: 0,
      changedLines: 0,
    };
  }

  // Group changed regions separated by <= 2 * contextLines
  const hunks: Array<{ start: number; end: number }> = [];
  for (const idx of changedIndices) {
    const start = Math.max(0, idx - contextLines);
    const end = Math.min(ops.length - 1, idx + contextLines);
    const last = hunks[hunks.length - 1];
    if (last && start <= last.end + 1) {
      last.end = Math.max(last.end, end);
    } else {
      hunks.push({ start, end });
    }
  }

  for (const hunk of hunks) {
    let oldLine = 1;
    let newLine = 1;
    for (let k = 0; k < hunk.start; k++) {
      if (ops[k].type === 'equal' || ops[k].type === 'delete') oldLine++;
      if (ops[k].type === 'equal' || ops[k].type === 'insert') newLine++;
    }
    let oldCount = 0;
    let newCount = 0;
    const body: string[] = [];
    for (let k = hunk.start; k <= hunk.end; k++) {
      const op = ops[k];
      if (op.type === 'equal') {
        oldCount++;
        newCount++;
        body.push(` ${op.text}`);
      } else if (op.type === 'delete') {
        oldCount++;
        deletions++;
        body.push(`-${op.text}`);
      } else {
        newCount++;
        additions++;
        body.push(`+${op.text}`);
      }
    }
    lines.push(`@@ -${oldLine},${oldCount} +${newLine},${newCount} @@`);
    lines.push(...body);
  }

  const diff = lines.join('\n') + '\n';
  return {
    diff,
    diffHash: sha256Hex(diff),
    additions,
    deletions,
    changedLines: additions + deletions,
  };
}
