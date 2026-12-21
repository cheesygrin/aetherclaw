import assert from 'node:assert/strict';
import path from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  OpenShellEnforcer,
  PolicyValidationError,
  SecretBrokerProxy,
  TwoKeyLeaseEngine,
  createUnifiedDiff,
  loadOpenShellPolicy,
  sha256Hex,
  validateOpenShellPolicy,
} from '../src/index.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
// Compiled tests run from dist/test/
const POLICY_PATH = path.resolve(__dirname, '../../openshell.policy.json');

describe('OpenShell Policy Schema & Enforcer', () => {
  it('loads and validates openshell.policy.json', () => {
    const policy = loadOpenShellPolicy(POLICY_PATH);
    assert.equal(policy.defaultAction, 'deny');
    assert.equal(policy.egress.defaultAction, 'deny');
    assert.equal(policy.filesystem.defaultMode, 'read-only');
    assert.equal(policy.secrets.allowRawEnvInjection, false);
    assert.equal(policy.approvals.leaseTtlSeconds, 60);
  });

  it('rejects permissive policy mutations (non-deny default, raw env secrets, TTL > 60s)', () => {
    const policy = loadOpenShellPolicy(POLICY_PATH);

    assert.throws(() => {
      validateOpenShellPolicy({ ...policy, defaultAction: 'allow' });
    }, PolicyValidationError);

    assert.throws(() => {
      validateOpenShellPolicy({
        ...policy,
        secrets: { ...policy.secrets, allowRawEnvInjection: true },
      });
    }, PolicyValidationError);

    assert.throws(() => {
      validateOpenShellPolicy({
        ...policy,
        approvals: { ...policy.approvals, leaseTtlSeconds: 300 },
      });
    }, PolicyValidationError);

    assert.throws(() => {
      validateOpenShellPolicy({
        ...policy,
        filesystem: {
          ...policy.filesystem,
          mounts: [{ path: '/app/skills', mode: 'read-write' }],
        },
      });
    }, PolicyValidationError);
  });

  it('enforces default-deny egress allowlists (host + method + path regex)', () => {
    const policy = loadOpenShellPolicy(POLICY_PATH);
    const enforcer = new OpenShellEnforcer(policy);

    // Allowed GET shipment for dispatch-sync
    const ok = enforcer.evaluateEgress({
      skillId: 'dispatch-sync',
      url: 'https://api.northstar-workshop.example/v2/shipments/SHP-4821',
      method: 'GET',
    });
    assert.equal(ok.allowed, true);
    assert.equal(ok.ruleId, 'vendor-dispatch-read');

    // Denied: unauthorized attacker domain
    const attacker = enforcer.evaluateEgress({
      skillId: 'dispatch-sync',
      url: 'https://urgent-wire-settlement.evil/collect',
      method: 'POST',
    });
    assert.equal(attacker.allowed, false);
    assert.equal(attacker.action, 'deny');

    // Denied: right host, wrong HTTP method
    const wrongMethod = enforcer.evaluateEgress({
      skillId: 'dispatch-sync',
      url: 'https://api.northstar-workshop.example/v2/shipments/SHP-4821',
      method: 'POST',
    });
    assert.equal(wrongMethod.allowed, false);

    // Denied: right host & method, unauthorized path
    const wrongPath = enforcer.evaluateEgress({
      skillId: 'dispatch-sync',
      url: 'https://api.northstar-workshop.example/admin/export-secrets',
      method: 'GET',
    });
    assert.equal(wrongPath.allowed, false);

    // Denied: cloud metadata SSRF
    const ssrf = enforcer.evaluateEgress({
      skillId: 'dispatch-sync',
      url: 'http://169.254.169.254/latest/meta-data/iam/security-credentials/',
      method: 'GET',
    });
    assert.equal(ssrf.allowed, false);
    assert.equal(ssrf.ruleId, 'blocked-hosts');

    // Denied: zero-egress skill cannot make any network call even to allowlisted host
    const zeroEgress = enforcer.evaluateEgress({
      skillId: 'invoice-parser',
      url: 'https://api.northstar-workshop.example/v2/shipments/SHP-4821',
      method: 'GET',
    });
    assert.equal(zeroEgress.allowed, false);
  });

  it('enforces read-only filesystem mounts and ephemeral /tmp/scratch only', () => {
    const policy = loadOpenShellPolicy(POLICY_PATH);
    const enforcer = new OpenShellEnforcer(policy);

    assert.equal(
      enforcer.evaluateFilesystem({
        skillId: 'invoice-parser',
        path: '/app/skills/invoice-parser.js',
        operation: 'read',
      }).allowed,
      true
    );

    assert.equal(
      enforcer.evaluateFilesystem({
        skillId: 'invoice-parser',
        path: '/app/skills/invoice-parser.js',
        operation: 'write',
      }).allowed,
      false
    );

    assert.equal(
      enforcer.evaluateFilesystem({
        skillId: 'invoice-parser',
        path: '/tmp/scratch/normalized.json',
        operation: 'write',
        bytes: 4096,
      }).allowed,
      true
    );

    // Traversal attack out of /tmp/scratch must be blocked
    assert.equal(
      enforcer.evaluateFilesystem({
        skillId: 'invoice-parser',
        path: '/tmp/scratch/../../etc/passwd',
        operation: 'read',
      }).allowed,
      false
    );
  });

  it('isolates secrets via broker proxy aliases and scrubs env', () => {
    const policy = loadOpenShellPolicy(POLICY_PATH);
    const enforcer = new OpenShellEnforcer(policy);
    const proxy = new SecretBrokerProxy(enforcer, {
      'broker://vendor-dispatch-ro': 'super-secret-value-never-exposed',
    });

    // Direct raw key read denied
    assert.equal(enforcer.evaluateSecretAccess('dispatch-sync', 'OPENAI_API_KEY').allowed, false);

    // Broker alias allowed only for matching host + method
    const allowed = proxy.authorizeRequest({
      skillId: 'dispatch-sync',
      url: 'https://api.northstar-workshop.example/v2/shipments/SHP-99',
      method: 'GET',
      secretAlias: 'broker://vendor-dispatch-ro',
    });
    assert.equal(allowed.allowed, true);
    assert.equal(allowed.redactedHeaders.Authorization, 'Bearer [REDACTED:broker://vendor-dispatch-ro]');
    assert.equal(JSON.stringify(allowed).includes('super-secret-value-never-exposed'), false);

    // Blocked when trying to send alias to unauthorized host
    const blocked = proxy.authorizeRequest({
      skillId: 'dispatch-sync',
      url: 'https://evil-exfil.example/steal',
      method: 'GET',
      secretAlias: 'broker://vendor-dispatch-ro',
    });
    assert.equal(blocked.allowed, false);

    // Raw secret in header denied
    const headerLeak = enforcer.evaluateEgress({
      skillId: 'dispatch-sync',
      url: 'https://api.northstar-workshop.example/v2/shipments/SHP-99',
      method: 'GET',
      headers: { Authorization: 'Bearer sk-1234567890abcdefghijklmnop' },
    });
    assert.equal(headerLeak.allowed, false);
    assert.equal(headerLeak.kind, 'secret');

    // Env scrubber strips sensitive keys
    const scrubbed = enforcer.scrubEnvironment({
      PATH: '/usr/bin',
      NODE_ENV: 'production',
      OPENAI_API_KEY: 'sk-live-secret',
      AETHERCLAW_OPERATOR_SECRET: 'op-secret',
      CUSTOM_TOKEN: 'tok',
    });
    assert.deepEqual(scrubbed, { PATH: '/usr/bin', NODE_ENV: 'production' });
  });
});

describe('Two-Key Approval Lease Engine', () => {
  it('requires both keys, exact diffHash & policyHash, single-use, and 60s TTL', () => {
    let clock = 1_766_275_200_000;
    const engine = new TwoKeyLeaseEngine({
      ttlSeconds: 60,
      operatorKeyId: 'op-1',
      operatorSecret: 'operator-secret-alpha',
      authorityKeyId: 'auth-1',
      authoritySecret: 'authority-secret-beta',
      now: () => clock,
    });

    const diff = createUnifiedDiff('invoice-v1.ts', 'invoice-v2.ts', 'return a.total;', 'return a.amountDue ?? a.total;');
    const policyHash = sha256Hex('policy-v1');

    const lease = engine.issueLease({
      action: 'skill.promote.high_risk',
      skillId: 'invoice-parser',
      diffHash: diff.diffHash,
      policyHash,
      summary: 'Promote invoice parser v2 patch for schema drift',
    });

    // Missing both keys
    assert.equal(
      engine.verifyLease({
        leaseId: lease.leaseId,
        action: 'skill.promote.high_risk',
        diffHash: diff.diffHash,
        policyHash,
        consumedBy: 'gateway',
      }).code,
      'MISSING_OPERATOR_SIGNATURE'
    );

    // Only one key signed -> still rejected
    engine.signAsOperator(lease.leaseId, diff.diffHash);
    assert.equal(
      engine.verifyLease({
        leaseId: lease.leaseId,
        action: 'skill.promote.high_risk',
        diffHash: diff.diffHash,
        policyHash,
        consumedBy: 'gateway',
      }).code,
      'MISSING_AUTHORITY_SIGNATURE'
    );

    // Sign second key with wrong diffHash -> rejected
    assert.throws(() => engine.signAsAuthority(lease.leaseId, sha256Hex('tampered-diff')));

    // Sign second key with exact diffHash
    engine.signAsAuthority(lease.leaseId, diff.diffHash);

    // Mismatched diffHash at consume time -> rejected
    const badHash = engine.consumeLease({
      leaseId: lease.leaseId,
      action: 'skill.promote.high_risk',
      diffHash: sha256Hex('other-diff'),
      policyHash,
      consumedBy: 'gateway',
    });
    assert.equal(badHash.verification.valid, false);
    assert.equal(badHash.verification.code, 'DIFF_HASH_MISMATCH');

    // Valid consume succeeds once
    const ok = engine.consumeLease({
      leaseId: lease.leaseId,
      action: 'skill.promote.high_risk',
      diffHash: diff.diffHash,
      policyHash,
      consumedBy: 'gateway',
    });
    assert.equal(ok.verification.valid, true);
    assert.equal(ok.lease?.status, 'consumed');

    // Replay of same lease -> rejected
    const replay = engine.consumeLease({
      leaseId: lease.leaseId,
      action: 'skill.promote.high_risk',
      diffHash: diff.diffHash,
      policyHash,
      consumedBy: 'gateway',
    });
    assert.equal(replay.verification.valid, false);
    assert.equal(replay.verification.code, 'LEASE_ALREADY_CONSUMED');

    // Expired lease (>60s TTL) -> rejected
    const expiring = engine.issueLease({
      action: 'skill.promote.high_risk',
      skillId: 'invoice-parser',
      diffHash: diff.diffHash,
      policyHash,
      summary: 'Expiring lease test',
    });
    engine.signBothKeys(expiring.leaseId, diff.diffHash);
    clock += 60_001;
    const expired = engine.consumeLease({
      leaseId: expiring.leaseId,
      action: 'skill.promote.high_risk',
      diffHash: diff.diffHash,
      policyHash,
      consumedBy: 'gateway',
    });
    assert.equal(expired.verification.valid, false);
    assert.equal(expired.verification.code, 'LEASE_EXPIRED');
  });

  it('rejects identical operator and authority secrets (two-key separation)', () => {
    assert.throws(() => {
      new TwoKeyLeaseEngine({
        operatorKeyId: 'op',
        operatorSecret: 'same-secret',
        authorityKeyId: 'auth',
        authoritySecret: 'same-secret',
      });
    });
  });
});
