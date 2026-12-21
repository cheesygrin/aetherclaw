import { createPublicKey, generateKeyPairSync, sign, verify } from 'node:crypto';
import type { ApprovalLease, LeaseVerificationResult } from './types.js';
import type { ApprovalAction } from './types.js';
import { randomBytes } from 'node:crypto';

export interface Ed25519KeyPair {
  keyId: string;
  publicKeyPem: string;
  privateKeyPem: string;
}

export function generateEd25519KeyPair(keyId: string): Ed25519KeyPair {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  return {
    keyId,
    publicKeyPem: publicKey.export({ type: 'spki', format: 'pem' }).toString(),
    privateKeyPem: privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
  };
}

export function buildCanonicalLeaseMessage(
  lease: Pick<
    ApprovalLease,
    'leaseId' | 'action' | 'skillId' | 'diffHash' | 'policyHash' | 'nonce' | 'issuedAt' | 'expiresAt'
  >,
  role: 'operator' | 'policy-authority'
): string {
  return [
    'AETHERCLAW-2KEY-ED25519-V2',
    role,
    lease.leaseId,
    lease.action,
    lease.skillId,
    lease.diffHash.toLowerCase(),
    lease.policyHash.toLowerCase(),
    lease.nonce,
    lease.issuedAt,
    lease.expiresAt,
  ].join('|');
}

export function signEd25519Message(privateKeyPem: string, message: string): string {
  return sign(null, Buffer.from(message, 'utf-8'), privateKeyPem).toString('base64');
}

export function verifyEd25519Message(
  publicKeyPemOrDerBase64: string,
  message: string,
  signatureBase64: string
): boolean {
  try {
    const keyObj = publicKeyPemOrDerBase64.includes('BEGIN PUBLIC KEY')
      ? createPublicKey(publicKeyPemOrDerBase64)
      : createPublicKey({
          key: Buffer.from(publicKeyPemOrDerBase64, 'base64'),
          format: 'der',
          type: 'spki',
        });
    return verify(null, Buffer.from(message, 'utf-8'), keyObj, Buffer.from(signatureBase64, 'base64'));
  } catch {
    return false;
  }
}

export interface AsymmetricLeaseConfig {
  ttlSeconds?: number;
  authorityKeyId: string;
  authorityPrivateKeyPem: string;
  authorityPublicKeyPem: string;
  /** Optional pre-registered Operator public key (PEM or base64 SPKI DER). Gateway NEVER holds Operator private key! */
  operatorPublicKeyPem?: string;
  now?: () => number;
}

/**
 * True Asymmetric Two-Key Lease Engine (Ed25519):
 * - Key 1 (Operator): Private key lives STRICTLY in the browser WebCrypto session or external CLI/HSM.
 *   The gateway only receives the public key + detached Ed25519 signature — it CANNOT self-sign Key 1!
 * - Key 2 (Policy Authority): Separate Ed25519 key held by the policy verifier.
 */
export class Ed25519TwoKeyLeaseEngine {
  private readonly ttlSeconds: number;
  private readonly authorityKeyId: string;
  private readonly authorityPrivateKeyPem: string;
  private readonly authorityPublicKeyPem: string;
  private readonly nowFn: () => number;
  private readonly leases = new Map<string, ApprovalLease>();
  private readonly operatorKeys = new Map<string, string>(); // keyId -> publicKey (PEM/base64 SPKI)
  private readonly usedNonces = new Set<string>();

  constructor(config: AsymmetricLeaseConfig) {
    const ttl = config.ttlSeconds ?? 60;
    if (ttl < 5 || ttl > 60) {
      throw new Error(`Lease TTL must be 5..60 seconds (got ${ttl})`);
    }
    this.ttlSeconds = ttl;
    this.authorityKeyId = config.authorityKeyId;
    this.authorityPrivateKeyPem = config.authorityPrivateKeyPem;
    this.authorityPublicKeyPem = config.authorityPublicKeyPem;
    this.nowFn = config.now ?? (() => Date.now());
    if (config.operatorPublicKeyPem) {
      this.operatorKeys.set('operator-default', config.operatorPublicKeyPem);
    }
  }

  getAuthorityPublicKeyPem(): string {
    return this.authorityPublicKeyPem;
  }

  registerOperatorPublicKey(keyId: string, publicKeySpki: string): void {
    // Reject identical key separation violation
    if (publicKeySpki.trim() === this.authorityPublicKeyPem.trim()) {
      throw new Error('Two-key separation violation: operator key cannot match policy authority key');
    }
    this.operatorKeys.set(keyId, publicKeySpki);
  }

  issueLease(input: {
    action: ApprovalAction;
    skillId: string;
    diffHash: string;
    policyHash: string;
    summary: string;
  }): ApprovalLease {
    const issuedMs = this.nowFn();
    const lease: ApprovalLease = {
      leaseId: `lease_${randomBytes(8).toString('hex')}`,
      action: input.action,
      skillId: input.skillId,
      diffHash: input.diffHash.toLowerCase(),
      policyHash: input.policyHash.toLowerCase(),
      summary: input.summary,
      nonce: randomBytes(16).toString('hex'),
      ttlSeconds: this.ttlSeconds,
      issuedAt: new Date(issuedMs).toISOString(),
      expiresAt: new Date(issuedMs + this.ttlSeconds * 1000).toISOString(),
      status: 'pending',
      signatures: { operator: null, authority: null },
      consumedAt: null,
      consumedBy: null,
    };
    this.leases.set(lease.leaseId, lease);
    return structuredClone(lease);
  }

  getSigningPayload(leaseId: string, role: 'operator' | 'policy-authority'): string {
    const lease = this.leases.get(leaseId);
    if (!lease) throw new Error(`Lease "${leaseId}" not found`);
    return buildCanonicalLeaseMessage(lease, role);
  }

  getLease(leaseId: string): ApprovalLease | undefined {
    const lease = this.leases.get(leaseId);
    if (!lease) return undefined;
    this.refreshExpiry(lease);
    return structuredClone(lease);
  }

  submitOperatorSignature(params: {
    leaseId: string;
    keyId: string;
    publicKeySpki?: string;
    signatureBase64: string;
    suppliedDiffHash: string;
  }): ApprovalLease {
    const lease = this.leases.get(params.leaseId);
    if (!lease) throw new Error(`Lease "${params.leaseId}" not found`);
    this.refreshExpiry(lease);
    if (lease.status === 'expired' || lease.status === 'consumed' || lease.status === 'revoked') {
      throw new Error(`Lease "${params.leaseId}" is ${lease.status}`);
    }
    if (lease.diffHash !== params.suppliedDiffHash.toLowerCase()) {
      throw new Error('Supplied diffHash does not match bound lease diffHash');
    }

    const pubKey = params.publicKeySpki ?? this.operatorKeys.get(params.keyId);
    if (!pubKey) {
      throw new Error(`Operator public key "${params.keyId}" is not registered`);
    }
    if (params.publicKeySpki) {
      this.registerOperatorPublicKey(params.keyId, params.publicKeySpki);
    }

    const message = buildCanonicalLeaseMessage(lease, 'operator');
    if (!verifyEd25519Message(pubKey, message, params.signatureBase64)) {
      throw new Error('INVALID_OPERATOR_ED25519_SIGNATURE');
    }

    lease.signatures.operator = {
      role: 'operator',
      keyId: params.keyId,
      signature: params.signatureBase64,
      signedAt: new Date(this.nowFn()).toISOString(),
    };
    if (lease.signatures.operator && lease.signatures.authority) {
      lease.status = 'approved';
    }
    return structuredClone(lease);
  }

  signAsAuthority(leaseId: string, suppliedDiffHash: string): ApprovalLease {
    const lease = this.leases.get(leaseId);
    if (!lease) throw new Error(`Lease "${leaseId}" not found`);
    this.refreshExpiry(lease);
    if (lease.status === 'expired' || lease.status === 'consumed' || lease.status === 'revoked') {
      throw new Error(`Lease "${leaseId}" is ${lease.status}`);
    }
    if (lease.diffHash !== suppliedDiffHash.toLowerCase()) {
      throw new Error('Supplied diffHash does not match bound lease diffHash');
    }

    const message = buildCanonicalLeaseMessage(lease, 'policy-authority');
    const sig = signEd25519Message(this.authorityPrivateKeyPem, message);
    lease.signatures.authority = {
      role: 'policy-authority',
      keyId: this.authorityKeyId,
      signature: sig,
      signedAt: new Date(this.nowFn()).toISOString(),
    };
    if (lease.signatures.operator && lease.signatures.authority) {
      lease.status = 'approved';
    }
    return structuredClone(lease);
  }

  consumeLease(input: {
    leaseId: string;
    action: ApprovalAction;
    diffHash: string;
    policyHash: string;
    consumedBy: string;
  }): { verification: LeaseVerificationResult; lease: ApprovalLease | null } {
    const lease = this.leases.get(input.leaseId);
    if (!lease) {
      return { verification: this.fail(input.leaseId, 'LEASE_NOT_FOUND', 'Lease not found'), lease: null };
    }
    this.refreshExpiry(lease);

    if (lease.status === 'revoked') {
      return { verification: this.fail(lease.leaseId, 'LEASE_REVOKED', 'Lease revoked'), lease: structuredClone(lease) };
    }
    if (lease.status === 'consumed' || this.usedNonces.has(lease.nonce)) {
      return { verification: this.fail(lease.leaseId, 'LEASE_ALREADY_CONSUMED', 'Single-use lease already consumed'), lease: structuredClone(lease) };
    }
    if (lease.status === 'expired') {
      return { verification: this.fail(lease.leaseId, 'LEASE_EXPIRED', 'Lease expired'), lease: structuredClone(lease) };
    }
    if (lease.action !== input.action) {
      return { verification: this.fail(lease.leaseId, 'ACTION_MISMATCH', 'Action mismatch'), lease: structuredClone(lease) };
    }
    if (lease.diffHash !== input.diffHash.toLowerCase()) {
      return { verification: this.fail(lease.leaseId, 'DIFF_HASH_MISMATCH', 'diffHash mismatch'), lease: structuredClone(lease) };
    }
    if (lease.policyHash !== input.policyHash.toLowerCase()) {
      return { verification: this.fail(lease.leaseId, 'POLICY_HASH_MISMATCH', 'policyHash mismatch'), lease: structuredClone(lease) };
    }
    if (!lease.signatures.operator) {
      return { verification: this.fail(lease.leaseId, 'MISSING_OPERATOR_SIGNATURE', 'Missing Operator Ed25519 signature'), lease: structuredClone(lease) };
    }
    if (!lease.signatures.authority) {
      return { verification: this.fail(lease.leaseId, 'MISSING_AUTHORITY_SIGNATURE', 'Missing Policy Authority Ed25519 signature'), lease: structuredClone(lease) };
    }

    const opPub = this.operatorKeys.get(lease.signatures.operator.keyId);
    if (
      !opPub ||
      !verifyEd25519Message(
        opPub,
        buildCanonicalLeaseMessage(lease, 'operator'),
        lease.signatures.operator.signature
      )
    ) {
      return { verification: this.fail(lease.leaseId, 'INVALID_OPERATOR_SIGNATURE', 'Operator Ed25519 signature invalid'), lease: structuredClone(lease) };
    }
    if (
      !verifyEd25519Message(
        this.authorityPublicKeyPem,
        buildCanonicalLeaseMessage(lease, 'policy-authority'),
        lease.signatures.authority.signature
      )
    ) {
      return { verification: this.fail(lease.leaseId, 'INVALID_AUTHORITY_SIGNATURE', 'Policy Authority Ed25519 signature invalid'), lease: structuredClone(lease) };
    }

    lease.status = 'consumed';
    lease.consumedAt = new Date(this.nowFn()).toISOString();
    lease.consumedBy = input.consumedBy;
    this.usedNonces.add(lease.nonce);
    return {
      verification: {
        valid: true,
        leaseId: lease.leaseId,
        code: 'OK',
        reason: 'Ed25519 asymmetric two-key lease verified & consumed',
      },
      lease: structuredClone(lease),
    };
  }

  private refreshExpiry(lease: ApprovalLease): void {
    if ((lease.status === 'pending' || lease.status === 'approved') && this.nowFn() >= Date.parse(lease.expiresAt)) {
      lease.status = 'expired';
    }
  }

  private fail(leaseId: string, code: LeaseVerificationResult['code'], reason: string): LeaseVerificationResult {
    return { valid: false, leaseId, code, reason };
  }
}
