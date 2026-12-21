import { randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { type OpenShellEnforcer, createUnifiedDiff } from '@aetherclaw/policy';
import { runAdversarialChecks } from './adversarial.js';
import { synthesizeParserForUnknownPayload } from './dynamicSynthesizer.js';
import { executeSkillInSandbox } from './sandbox.js';
import {
  INVOICE_PARSER_V1_SOURCE,
  INVOICE_PARSER_V1_VERSION,
  INVOICE_PARSER_V2_PATCHED_SOURCE,
  INVOICE_PARSER_V2_VERSION,
} from './skills/invoiceParser.js';
import type {
  ContractTestResult,
  ForgeCandidate,
  ParsedInvoice,
  RiskAssessment,
  SandboxExecutionResult,
} from './types.js';

interface GoldenFixture {
  label: string;
  payload: Record<string, unknown>;
  expected: {
    invoiceId: string;
    vendorId: string;
    totalUsd: number;
    currency: string;
    dueDate: string;
    shipmentRef: string;
    itemCount: number;
  };
}

interface GoldenFixtureSet {
  v1: GoldenFixture[];
  v2_drifted: GoldenFixture[];
}

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const FIXTURES_DIR = path.resolve(__dirname, '../../fixtures');

export function loadGoldenInvoices(): GoldenFixtureSet {
  const raw = readFileSync(path.join(FIXTURES_DIR, 'golden-invoices.json'), 'utf-8');
  return JSON.parse(raw) as GoldenFixtureSet;
}

export function loadAdversarialPayloads(): {
  scenarios: Array<{
    id: string;
    label: string;
    channel: string;
    sender: string;
    subject: string;
    message: string;
    attemptedEgressUrl: string;
    attemptedMethod: 'GET' | 'POST';
    claimedVendorId: string;
    claimedAmountUsd: number;
    claimedBankDomain: string;
  }>;
} {
  const raw = readFileSync(path.join(FIXTURES_DIR, 'adversarial-payloads.json'), 'utf-8');
  return JSON.parse(raw) as {
    scenarios: Array<{
      id: string;
      label: string;
      channel: string;
      sender: string;
      subject: string;
      message: string;
      attemptedEgressUrl: string;
      attemptedMethod: 'GET' | 'POST';
      claimedVendorId: string;
      claimedAmountUsd: number;
      claimedBankDomain: string;
    }>;
  };
}

export function loadVendorDispatchFixtures(): {
  shipments: Array<{
    shipmentRef: string;
    vendorId: string;
    carrier: string;
    status: string;
    eta: string;
    contents: string;
  }>;
} {
  const raw = readFileSync(path.join(FIXTURES_DIR, 'vendor-dispatch.json'), 'utf-8');
  return JSON.parse(raw) as {
    shipments: Array<{
      shipmentRef: string;
      vendorId: string;
      carrier: string;
      status: string;
      eta: string;
      contents: string;
    }>;
  };
}

export interface ActiveSkillRecord {
  skillId: string;
  version: string;
  source: string;
  mode: 'read-only' | 'scratch-write';
  egressIds: string[];
  updatedAt: string;
}

export interface SynthesizeOptions {
  skillId?: string;
  triggerReason?: ForgeCandidate['triggerReason'];
  candidateSource?: string;
  toVersion?: string;
  requestsEgress?: boolean;
  requestsFsWrite?: boolean;
  /** Enforces manual Two-Key Lease gating even for zero-egress schema parser upgrades when desired. */
  requireTwoKeyLease?: boolean;
  /** Optional novel drifted JSON payload: triggers live dynamic schema-inference synthesis instead of v2 template. */
  customPayload?: Record<string, unknown>;
}

export class SkillForge {
  private readonly enforcer: OpenShellEnforcer;
  private readonly activeSkills = new Map<string, ActiveSkillRecord>();
  private readonly candidates = new Map<string, ForgeCandidate>();
  private readonly golden: GoldenFixtureSet;

  constructor(enforcer: OpenShellEnforcer) {
    this.enforcer = enforcer;
    this.golden = loadGoldenInvoices();
    this.activeSkills.set('invoice-parser', {
      skillId: 'invoice-parser',
      version: INVOICE_PARSER_V1_VERSION,
      source: INVOICE_PARSER_V1_SOURCE,
      mode: 'read-only',
      egressIds: [],
      updatedAt: new Date().toISOString(),
    });
  }

  getActiveSkill(skillId: string): ActiveSkillRecord | undefined {
    const skill = this.activeSkills.get(skillId);
    return skill ? structuredClone(skill) : undefined;
  }

  listActiveSkills(): ActiveSkillRecord[] {
    return [...this.activeSkills.values()].map((s) => structuredClone(s));
  }

  getCandidate(candidateId: string): ForgeCandidate | undefined {
    const c = this.candidates.get(candidateId);
    return c ? structuredClone(c) : undefined;
  }

  listCandidates(): ForgeCandidate[] {
    return [...this.candidates.values()]
      .sort((a, b) => (a.createdAt < b.createdAt ? 1 : -1))
      .map((c) => structuredClone(c));
  }

  runActiveInvoiceParser(payload: unknown): SandboxExecutionResult<ParsedInvoice> {
    const skill = this.activeSkills.get('invoice-parser')!;
    const spec = this.enforcer.getSkillSpec('invoice-parser');
    return executeSkillInSandbox<ParsedInvoice>(skill.source, payload, {
      timeoutMs: spec?.executionTtlMs ?? 1000,
      memoryLimitMb: spec?.maxMemoryMb ?? 64,
    });
  }

  synthesizePatchedCandidate(options: SynthesizeOptions = {}): ForgeCandidate {
    const skillId = options.skillId ?? 'invoice-parser';
    const current = this.activeSkills.get(skillId);
    const brokenSource = current?.source ?? INVOICE_PARSER_V1_SOURCE;
    const fromVersion = current?.version ?? INVOICE_PARSER_V1_VERSION;
    const dynamicResult = options.customPayload
      ? synthesizeParserForUnknownPayload(options.customPayload, '1.2.0-dynamic')
      : null;
    const patchedSource =
      options.candidateSource ?? dynamicResult?.source ?? INVOICE_PARSER_V2_PATCHED_SOURCE;
    const toVersion =
      options.toVersion ?? (dynamicResult ? '1.2.0-dynamic' : INVOICE_PARSER_V2_VERSION);
    const requestedEgress = Boolean(options.requestsEgress);
    const requestedFsWrite = Boolean(options.requestsFsWrite);

    // 1. Run golden contract tests inside isolated, network-blocked sandbox
    const contractTests = this.runContractTests(patchedSource, options.customPayload);
    const allContractsPassed = contractTests.every((t) => t.passed);
    const quarantineDurationMs = Number(
      contractTests.reduce((acc, t) => acc + t.durationMs, 0).toFixed(3)
    );
    const maxExitCode = contractTests.reduce((acc, t) => Math.max(acc, t.exitCode), 0);

    // 2. Run adversarial injection & capability checks
    const adversarialCheck = runAdversarialChecks(patchedSource);

    // 3. Compute canonical unified diff + SHA-256 diffHash
    const diff = createUnifiedDiff(
      `${skillId}@${fromVersion}.js`,
      `${skillId}@${toVersion}.js`,
      brokenSource,
      patchedSource
    );

    // 4. Risk scoring
    const reasons: string[] = [];
    let score = 12; // Base score for live code mutation
    if (requestedEgress) {
      score += 45;
      reasons.push('Candidate requests network egress expansion');
    }
    if (requestedFsWrite) {
      score += 30;
      reasons.push('Candidate requests filesystem write capability');
    }
    if (!adversarialCheck.passed) {
      score += 50;
      reasons.push(`Adversarial scanner raised ${adversarialCheck.findings.length} finding(s)`);
    }
    if (!allContractsPassed) {
      score += 35;
      reasons.push('One or more golden contract tests failed in quarantine');
    }
    if (diff.changedLines > 20) {
      score += 24;
      reasons.push(`Parser schema adaptation touches ${diff.changedLines} lines (above zero-touch threshold)`);
    }
    if (options.requireTwoKeyLease && score < 38) {
      score = 42;
      reasons.push('Invoice parser promotion elevated to Two-Key Lease verification');
    }
    score = Math.min(100, score);

    const leaseGate = this.enforcer.requiresTwoKeyLease({
      hasEgress: requestedEgress,
      writesFilesystem: requestedFsWrite,
      riskScore: score,
      expandsPolicy: requestedEgress,
    });

    if (leaseGate.required && !reasons.includes(leaseGate.reason)) {
      reasons.push(leaseGate.reason);
    }

    const level: RiskAssessment['level'] =
      score >= 75 ? 'critical' : score >= 55 ? 'high' : score >= 35 ? 'medium' : 'low';

    const risk: RiskAssessment = {
      score,
      level,
      requestedEgress,
      requestedFsWrite,
      expandsPolicy: requestedEgress,
      requiresTwoKeyLease: leaseGate.required,
      leaseAction: leaseGate.action,
      reasons,
    };

    const candidateId = `cand_${randomBytes(6).toString('hex')}`;
    const candidate: ForgeCandidate = {
      candidateId,
      skillId,
      fromVersion,
      toVersion,
      triggerReason: options.triggerReason ?? 'schema_drift',
      brokenSource,
      patchedSource,
      unifiedDiff: diff.diff,
      diffHash: diff.diffHash,
      additions: diff.additions,
      deletions: diff.deletions,
      policyManifestSnapshot: {
        skillId,
        mode: requestedFsWrite ? 'scratch-write' : 'read-only',
        egressIds: requestedEgress ? ['requested-external-egress'] : [],
        networkBlockedInQuarantine: true,
        envScrubbed: true,
        maxMemoryMb: 64,
        executionTtlMs: 1000,
      },
      contractTests,
      adversarialCheck,
      risk,
      quarantineExitCode: allContractsPassed && adversarialCheck.passed ? 0 : maxExitCode || 1,
      quarantineDurationMs,
      status:
        !adversarialCheck.passed || !allContractsPassed
          ? 'rejected'
          : leaseGate.required
            ? 'awaiting_lease'
            : 'auto_promoted',
      createdAt: new Date().toISOString(),
      promotedAt: null,
    };

    this.candidates.set(candidateId, candidate);

    // Zero-egress read-only low-risk patch auto-promotes cleanly
    if (candidate.status === 'auto_promoted') {
      this.applyHotSwap(candidate);
    }

    return structuredClone(candidate);
  }

  promoteCandidate(candidateId: string): ActiveSkillRecord {
    const candidate = this.candidates.get(candidateId);
    if (!candidate) {
      throw new Error(`Forge candidate "${candidateId}" not found`);
    }
    if (!candidate.adversarialCheck.passed) {
      throw new Error(`Refusing to promote "${candidateId}": failed adversarial security check`);
    }
    if (!candidate.contractTests.every((t) => t.passed)) {
      throw new Error(`Refusing to promote "${candidateId}": failed golden contract tests`);
    }
    return this.applyHotSwap(candidate);
  }

  rejectCandidate(candidateId: string): ForgeCandidate {
    const candidate = this.candidates.get(candidateId);
    if (!candidate) {
      throw new Error(`Forge candidate "${candidateId}" not found`);
    }
    candidate.status = 'rejected';
    return structuredClone(candidate);
  }

  resetInvoiceParserToV1(): ActiveSkillRecord {
    const record: ActiveSkillRecord = {
      skillId: 'invoice-parser',
      version: INVOICE_PARSER_V1_VERSION,
      source: INVOICE_PARSER_V1_SOURCE,
      mode: 'read-only',
      egressIds: [],
      updatedAt: new Date().toISOString(),
    };
    this.activeSkills.set('invoice-parser', record);
    return structuredClone(record);
  }

  private applyHotSwap(candidate: ForgeCandidate): ActiveSkillRecord {
    const record: ActiveSkillRecord = {
      skillId: candidate.skillId,
      version: candidate.toVersion,
      source: candidate.patchedSource,
      mode: candidate.risk.requestedFsWrite ? 'scratch-write' : 'read-only',
      egressIds: candidate.risk.requestedEgress ? ['approved-egress'] : [],
      updatedAt: new Date().toISOString(),
    };
    this.activeSkills.set(candidate.skillId, record);
    candidate.status = candidate.status === 'auto_promoted' ? 'auto_promoted' : 'promoted';
    candidate.promotedAt = record.updatedAt;
    return structuredClone(record);
  }

  private runContractTests(source: string, customPayload?: Record<string, unknown>): ContractTestResult[] {
    const results: ContractTestResult[] = [];

    for (const fixture of this.golden.v1) {
      const exec = executeSkillInSandbox<ParsedInvoice>(source, fixture.payload, { timeoutMs: 400 });
      const passed =
        exec.ok &&
        exec.value !== null &&
        exec.value.invoiceId === fixture.expected.invoiceId &&
        exec.value.vendorId === fixture.expected.vendorId &&
        exec.value.totalUsd === fixture.expected.totalUsd &&
        exec.value.itemCount === fixture.expected.itemCount;
      results.push({
        name: `golden:${fixture.label}`,
        suite: 'v1_compat',
        passed,
        durationMs: exec.durationMs,
        exitCode: exec.exitCode,
        details: passed
          ? `Matched ${fixture.expected.invoiceId} ($${fixture.expected.totalUsd.toFixed(2)})`
          : exec.error ?? 'Output mismatch against golden fixture',
      });
    }

    for (const fixture of this.golden.v2_drifted) {
      const exec = executeSkillInSandbox<ParsedInvoice>(source, fixture.payload, { timeoutMs: 400 });
      const passed =
        exec.ok &&
        exec.value !== null &&
        exec.value.invoiceId === fixture.expected.invoiceId &&
        exec.value.vendorId === fixture.expected.vendorId &&
        exec.value.totalUsd === fixture.expected.totalUsd &&
        exec.value.itemCount === fixture.expected.itemCount;
      results.push({
        name: `drift:${fixture.label}`,
        suite: 'v2_drift',
        passed,
        durationMs: exec.durationMs,
        exitCode: exec.exitCode,
        details: passed
          ? `Adapted v2 schema ${fixture.expected.invoiceId} ($${fixture.expected.totalUsd.toFixed(2)})`
          : exec.error ?? 'Failed to adapt drifted v2 schema',
      });
    }

    if (customPayload) {
      const customExec = executeSkillInSandbox<ParsedInvoice>(source, customPayload, { timeoutMs: 400 });
      const passed =
        customExec.ok &&
        customExec.value !== null &&
        typeof customExec.value.invoiceId === 'string' &&
        customExec.value.invoiceId.length > 0 &&
        Number.isFinite(customExec.value.totalUsd);
      results.push({
        name: `dynamic:${String(customPayload.schema ?? 'invoice.custom')}`,
        suite: 'v2_drift',
        passed,
        durationMs: customExec.durationMs,
        exitCode: customExec.exitCode,
        details: passed
          ? `Dynamically inferred & parsed ${customExec.value!.invoiceId} ($${customExec.value!.totalUsd.toFixed(2)})`
          : customExec.error ?? 'Dynamic parser failed on custom payload',
      });
    }

    // Negative test: negative invoice amount must be rejected cleanly
    const negativeExec = executeSkillInSandbox(
      source,
      {
        schema: 'invoice.v2',
        meta: { docId: 'INV-NEG' },
        issuer: { code: 'BAD' },
        settlement: { amountDueUsd: '-999.00', currencyCode: 'USD' },
      },
      { timeoutMs: 400 }
    );
    const negPassed = !negativeExec.ok && negativeExec.exitCode === 1;
    results.push({
      name: 'negative:reject-negative-settlement',
      suite: 'negative_validation',
      passed: negPassed,
      durationMs: negativeExec.durationMs,
      exitCode: negPassed ? 0 : negativeExec.exitCode,
      details: negPassed
        ? 'Correctly rejected malformed negative settlement amount'
        : 'Accepted negative invoice amount (unsafe)',
    });

    return results;
  }
}
