import assert from 'node:assert/strict';
import path from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  Ed25519TwoKeyLeaseEngine,
  buildCanonicalLeaseMessage,
  compileToOpenShellYaml,
  generateEd25519KeyPair,
  loadOpenShellPolicy,
  sha256Hex,
  signEd25519Message,
} from '../src/index.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const POLICY_PATH = path.resolve(__dirname, '../../openshell.policy.json');

describe('Ed25519 Asymmetric Two-Key Separation', () => {
  it('enforces detached operator Ed25519 key separation and rejects forgery', () => {
    const operator = generateEd25519KeyPair('operator-webcrypto-01');
    const attacker = generateEd25519KeyPair('attacker-fake-key');
    const authority = generateEd25519KeyPair('policy-authority-01');

    const engine = new Ed25519TwoKeyLeaseEngine({
      ttlSeconds: 60,
      authorityKeyId: authority.keyId,
      authorityPrivateKeyPem: authority.privateKeyPem,
      authorityPublicKeyPem: authority.publicKeyPem,
      operatorPublicKeyPem: operator.publicKeyPem,
    });
    engine.registerOperatorPublicKey(operator.keyId, operator.publicKeyPem);

    const diffHash = sha256Hex('real-patch-diff-v2');
    const policyHash = sha256Hex('openshell-policy-v1');
    const lease = engine.issueLease({
      action: 'skill.promote.high_risk',
      skillId: 'invoice-parser',
      diffHash,
      policyHash,
      summary: 'Asymmetric Ed25519 promotion gate',
    });

    // Reject forged signature signed by attacker private key
    const opMessage = buildCanonicalLeaseMessage(lease, 'operator');
    const forgedSig = signEd25519Message(attacker.privateKeyPem, opMessage);
    assert.throws(() => {
      engine.submitOperatorSignature({
        leaseId: lease.leaseId,
        keyId: operator.keyId,
        signatureBase64: forgedSig,
        suppliedDiffHash: diffHash,
      });
    }, /INVALID_OPERATOR_ED25519_SIGNATURE/);

    // Reject operator reusing authority public key
    assert.throws(() => {
      engine.registerOperatorPublicKey('clone', authority.publicKeyPem);
    }, /Two-key separation violation/);

    // Valid detached Operator Ed25519 signature succeeds
    const validOpSig = signEd25519Message(operator.privateKeyPem, opMessage);
    engine.submitOperatorSignature({
      leaseId: lease.leaseId,
      keyId: operator.keyId,
      signatureBase64: validOpSig,
      suppliedDiffHash: diffHash,
    });

    // Cannot consume until Policy Authority also signs
    const missingAuth = engine.consumeLease({
      leaseId: lease.leaseId,
      action: 'skill.promote.high_risk',
      diffHash,
      policyHash,
      consumedBy: 'gateway',
    });
    assert.equal(missingAuth.verification.code, 'MISSING_AUTHORITY_SIGNATURE');

    // Authority signs -> atomic consume succeeds exactly once
    engine.signAsAuthority(lease.leaseId, diffHash);
    const ok = engine.consumeLease({
      leaseId: lease.leaseId,
      action: 'skill.promote.high_risk',
      diffHash,
      policyHash,
      consumedBy: 'gateway',
    });
    assert.equal(ok.verification.valid, true);

    // Replay rejected
    const replay = engine.consumeLease({
      leaseId: lease.leaseId,
      action: 'skill.promote.high_risk',
      diffHash,
      policyHash,
      consumedBy: 'gateway',
    });
    assert.equal(replay.verification.code, 'LEASE_ALREADY_CONSUMED');
  });
});

describe('NVIDIA OpenShell YAML Policy Compiler', () => {
  it('compiles authentic OpenShell version: 1 YAML with Landlock and binary-scoped egress', () => {
    const policy = loadOpenShellPolicy(POLICY_PATH);
    const yaml = compileToOpenShellYaml(policy);
    assert.match(yaml, /^version: 1/m);
    assert.match(yaml, /landlock:/);
    assert.match(yaml, /compatibility: hard_requirement/);
    assert.match(yaml, /network_policies:/);
    assert.match(yaml, /host: router\.requesty\.ai/);
    assert.match(yaml, /protocol: rest/);
    assert.match(yaml, /enforcement: enforce/);
    assert.match(yaml, /binaries:/);
    assert.match(yaml, /path: \/usr\/local\/bin\/node/);
  });
});
