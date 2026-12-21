import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import type {
  ApprovalAction,
  ApprovalLease,
  LeaseVerificationResult,
} from './types.js';

export interface TwoKeyLeaseEngineConfig {
  ttlSeconds?: number;
  operatorKeyId: string;
  operatorSecret: string;
  authorityKeyId: string;
  authoritySecret: string;
  now?: () => number;
}

export interface IssueLeaseInput {
  action: ApprovalAction;
  skillId: string;
  diffHash: string;
  policyHash: string;
  summary: string;
}

export interface ConsumeLeaseInput {
  leaseId: string;
  action: ApprovalAction;
  diffHash: string;
  policyHash: string;
  consumedBy: string;
}

export class TwoKeyLeaseEngine {
  private readonly ttlSeconds: number;
  private readonly operatorKeyId: string;
  private readonly operatorSecret: string;
  private readonly authorityKeyId: string;
  private readonly authoritySecret: string;
  private readonly nowFn: () => number;
  private readonly leases = new Map<string, ApprovalLease>();
  private readonly usedNonces = new Set<string>();

  constructor(config: TwoKeyLeaseEngineConfig) {
    const ttl = config.ttlSeconds ?? 60;
    if (ttl < 5 || ttl > 60) {
      throw new Error(`Two-key lease TTL must be between 5 and 60 seconds (got ${ttl})`);
    }
    if (!config.operatorSecret || !config.authoritySecret) {
      throw new Error('Both operatorSecret and authoritySecret must be non-empty');
    }
    if (config.operatorSecret === config.authoritySecret) {
      throw new Error('Two-key separation violation: operator and authority secrets must differ');
    }
    this.ttlSeconds = ttl;
    this.operatorKeyId = config.operatorKeyId;
    this.operatorSecret = config.operatorSecret;
    this.authorityKeyId = config.authorityKeyId;
    this.authoritySecret = config.authoritySecret;
    this.nowFn = config.now ?? (() => Date.now());
  }

  issueLease(input: IssueLeaseInput): ApprovalLease {
    if (!/^[a-f0-9]{64}$/i.test(input.diffHash)) {
      throw new Error('diffHash must be a valid 64-char SHA-256 hex digest');
    }
    if (!/^[a-f0-9]{64}$/i.test(input.policyHash)) {
      throw new Error('policyHash must be a valid 64-char SHA-256 hex digest');
    }

    const issuedAtMs = this.nowFn();
    const expiresAtMs = issuedAtMs + this.ttlSeconds * 1000;
    const leaseId = `lease_${randomBytes(8).toString('hex')}`;
    const nonce = randomBytes(16).toString('hex');

    const lease: ApprovalLease = {
      leaseId,
      action: input.action,
      skillId: input.skillId,
      diffHash: input.diffHash.toLowerCase(),
      policyHash: input.policyHash.toLowerCase(),
      summary: input.summary,
      nonce,
      ttlSeconds: this.ttlSeconds,
      issuedAt: new Date(issuedAtMs).toISOString(),
      expiresAt: new Date(expiresAtMs).toISOString(),
      status: 'pending',
      signatures: {
        operator: null,
        authority: null,
      },
      consumedAt: null,
      consumedBy: null,
    };

    this.leases.set(leaseId, lease);
    return structuredClone(lease);
  }

  getLease(leaseId: string): ApprovalLease | undefined {
    const lease = this.leases.get(leaseId);
    if (!lease) return undefined;
    this.refreshExpiry(lease);
    return structuredClone(lease);
  }

  listLeases(): ApprovalLease[] {
    const out: ApprovalLease[] = [];
    for (const lease of this.leases.values()) {
      this.refreshExpiry(lease);
      out.push(structuredClone(lease));
    }
    return out.sort((a, b) => (a.issuedAt < b.issuedAt ? 1 : -1));
  }

  listActiveLeases(): ApprovalLease[] {
    return this.listLeases().filter((l) => l.status === 'pending' || l.status === 'approved');
  }

  signAsOperator(leaseId: string, suppliedDiffHash: string): ApprovalLease {
    const lease = this.mustGetMutable(leaseId);
    this.assertSignable(lease, suppliedDiffHash);

    const payload = this.buildSigningPayload(lease, 'operator');
    lease.signatures.operator = {
      role: 'operator',
      keyId: this.operatorKeyId,
      signature: this.sign(this.operatorSecret, payload),
      signedAt: new Date(this.nowFn()).toISOString(),
    };
    this.updateStatusIfBothSigned(lease);
    return structuredClone(lease);
  }

  signAsAuthority(leaseId: string, suppliedDiffHash: string): ApprovalLease {
    const lease = this.mustGetMutable(leaseId);
    this.assertSignable(lease, suppliedDiffHash);

    const payload = this.buildSigningPayload(lease, 'policy-authority');
    lease.signatures.authority = {
      role: 'policy-authority',
      keyId: this.authorityKeyId,
      signature: this.sign(this.authoritySecret, payload),
      signedAt: new Date(this.nowFn()).toISOString(),
    };
    this.updateStatusIfBothSigned(lease);
    return structuredClone(lease);
  }

  /**
   * Convenience dual-sign check for single-click demo UI where the user explicitly
   * confirms both Operator and Policy Authority keys bound to the exact diffHash.
   */
  signBothKeys(leaseId: string, suppliedDiffHash: string): ApprovalLease {
    this.signAsOperator(leaseId, suppliedDiffHash);
    return this.signAsAuthority(leaseId, suppliedDiffHash);
  }

  revokeLease(leaseId: string): ApprovalLease {
    const lease = this.mustGetMutable(leaseId);
    if (lease.status === 'consumed') {
      throw new Error(`Lease "${leaseId}" is already consumed and cannot be revoked`);
    }
    lease.status = 'revoked';
    return structuredClone(lease);
  }

  verifyLease(input: ConsumeLeaseInput): LeaseVerificationResult {
    const lease = this.leases.get(input.leaseId);
    if (!lease) {
      return this.fail(input.leaseId, 'LEASE_NOT_FOUND', `Lease "${input.leaseId}" does not exist`);
    }

    this.refreshExpiry(lease);

    if (lease.status === 'revoked') {
      return this.fail(lease.leaseId, 'LEASE_REVOKED', `Lease "${lease.leaseId}" has been revoked`);
    }
    if (lease.status === 'consumed' || this.usedNonces.has(lease.nonce)) {
      return this.fail(
        lease.leaseId,
        'LEASE_ALREADY_CONSUMED',
        `Lease "${lease.leaseId}" is single-use and has already been consumed`
      );
    }
    if (lease.status === 'expired' || this.nowFn() >= Date.parse(lease.expiresAt)) {
      lease.status = 'expired';
      return this.fail(
        lease.leaseId,
        'LEASE_EXPIRED',
        `Lease "${lease.leaseId}" expired at ${lease.expiresAt} (TTL ${lease.ttlSeconds}s)`
      );
    }
    if (lease.action !== input.action) {
      return this.fail(
        lease.leaseId,
        'ACTION_MISMATCH',
        `Lease action "${lease.action}" does not match requested action "${input.action}"`
      );
    }
    if (lease.diffHash !== input.diffHash.toLowerCase()) {
      return this.fail(
        lease.leaseId,
        'DIFF_HASH_MISMATCH',
        `Diff hash mismatch: lease bound to ${lease.diffHash.slice(0, 12)}…, got ${input.diffHash.slice(0, 12)}…`
      );
    }
    if (lease.policyHash !== input.policyHash.toLowerCase()) {
      return this.fail(
        lease.leaseId,
        'POLICY_HASH_MISMATCH',
        `Policy hash mismatch: lease bound to ${lease.policyHash.slice(0, 12)}…, current policy is ${input.policyHash.slice(0, 12)}…`
      );
    }
    if (!lease.signatures.operator) {
      return this.fail(
        lease.leaseId,
        'MISSING_OPERATOR_SIGNATURE',
        'Operator key signature (Key 1 of 2) is missing'
      );
    }
    if (!lease.signatures.authority) {
      return this.fail(
        lease.leaseId,
        'MISSING_AUTHORITY_SIGNATURE',
        'Policy Authority key signature (Key 2 of 2) is missing'
      );
    }

    const expectedOp = this.sign(this.operatorSecret, this.buildSigningPayload(lease, 'operator'));
    if (!this.safeEqualHex(expectedOp, lease.signatures.operator.signature)) {
      return this.fail(
        lease.leaseId,
        'INVALID_OPERATOR_SIGNATURE',
        'Operator HMAC-SHA256 signature verification failed'
      );
    }

    const expectedAuth = this.sign(
      this.authoritySecret,
      this.buildSigningPayload(lease, 'policy-authority')
    );
    if (!this.safeEqualHex(expectedAuth, lease.signatures.authority.signature)) {
      return this.fail(
        lease.leaseId,
        'INVALID_AUTHORITY_SIGNATURE',
        'Policy Authority HMAC-SHA256 signature verification failed'
      );
    }

    return {
      valid: true,
      leaseId: lease.leaseId,
      code: 'OK',
      reason: `Two-key lease verified (TTL remaining: ${Math.max(0, Math.ceil((Date.parse(lease.expiresAt) - this.nowFn()) / 1000))}s)`,
    };
  }

  /**
   * Atomically verifies and consumes a single-use two-key lease.
   * Subsequent calls with the same leaseId or nonce are rejected.
   */
  consumeLease(input: ConsumeLeaseInput): {
    verification: LeaseVerificationResult;
    lease: ApprovalLease | null;
  } {
    const verification = this.verifyLease(input);
    if (!verification.valid) {
      return { verification, lease: this.getLease(input.leaseId) ?? null };
    }

    const lease = this.leases.get(input.leaseId)!;
    lease.status = 'consumed';
    lease.consumedAt = new Date(this.nowFn()).toISOString();
    lease.consumedBy = input.consumedBy;
    this.usedNonces.add(lease.nonce);
    return { verification, lease: structuredClone(lease) };
  }

  private buildSigningPayload(lease: ApprovalLease, role: 'operator' | 'policy-authority'): string {
    return [
      'AETHERCLAW-2KEY-V1',
      role,
      lease.leaseId,
      lease.action,
      lease.skillId,
      lease.diffHash,
      lease.policyHash,
      lease.nonce,
      lease.issuedAt,
      lease.expiresAt,
    ].join('|');
  }

  private sign(secret: string, payload: string): string {
    return createHmac('sha256', secret).update(payload).digest('hex');
  }

  private safeEqualHex(a: string, b: string): boolean {
    if (a.length !== b.length) return false;
    try {
      return timingSafeEqual(Buffer.from(a, 'hex'), Buffer.from(b, 'hex'));
    } catch {
      return false;
    }
  }

  private refreshExpiry(lease: ApprovalLease): void {
    if ((lease.status === 'pending' || lease.status === 'approved') && this.nowFn() >= Date.parse(lease.expiresAt)) {
      lease.status = 'expired';
    }
  }

  private mustGetMutable(leaseId: string): ApprovalLease {
    const lease = this.leases.get(leaseId);
    if (!lease) {
      throw new Error(`Lease "${leaseId}" not found`);
    }
    this.refreshExpiry(lease);
    return lease;
  }

  private assertSignable(lease: ApprovalLease, suppliedDiffHash: string): void {
    if (lease.status === 'expired') {
      throw new Error(`Lease "${lease.leaseId}" has expired`);
    }
    if (lease.status === 'consumed') {
      throw new Error(`Lease "${lease.leaseId}" has already been consumed`);
    }
    if (lease.status === 'revoked') {
      throw new Error(`Lease "${lease.leaseId}" has been revoked`);
    }
    if (lease.diffHash !== suppliedDiffHash.toLowerCase()) {
      throw new Error(
        `Refusing to sign lease "${lease.leaseId}": supplied diffHash does not match bound diffHash`
      );
    }
  }

  private updateStatusIfBothSigned(lease: ApprovalLease): void {
    if (lease.signatures.operator && lease.signatures.authority && lease.status === 'pending') {
      lease.status = 'approved';
    }
  }

  private fail(
    leaseId: string,
    code: LeaseVerificationResult['code'],
    reason: string
  ): LeaseVerificationResult {
    return { valid: false, leaseId, code, reason };
  }
}
