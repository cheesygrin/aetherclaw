import assert from 'node:assert/strict';
import path from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import { OpenShellEnforcer, loadOpenShellPolicy } from '@aetherclaw/policy';
import { SkillForge, synthesizeParserForUnknownPayload } from '../src/index.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const POLICY_PATH = path.resolve(__dirname, '../../../policy/openshell.policy.json');

describe('Dynamic Unknown-Schema Forge Synthesizer', () => {
  it('infers and safely parses an arbitrary novel vendor JSON schema', () => {
    const customPayload = {
      schema: 'kringle.billing.v9',
      doc: { ref: 'KRN-2026-888' },
      who: { code: 'VND-KRINGLE', company: 'Kringle Timber Co.' },
      money: { due: '$742.50', currency: 'USD' },
      payBy: '2027-01-12',
      tracking: 'SHP-XMAS-9',
      entries: [{ sku: 'OAK-1', qty: 10 }],
    };

    const synth = synthesizeParserForUnknownPayload(customPayload, '1.2.0-dynamic');
    assert.ok(synth.confidence >= 80);

    const enforcer = new OpenShellEnforcer(loadOpenShellPolicy(POLICY_PATH));
    const forge = new SkillForge(enforcer);
    const candidate = forge.synthesizePatchedCandidate({
      skillId: 'invoice-parser',
      triggerReason: 'schema_drift',
      customPayload,
      requireTwoKeyLease: true,
    });

    assert.equal(candidate.adversarialCheck.passed, true);
    assert.equal(candidate.contractTests.every((t) => t.passed), true);
    assert.equal(candidate.status, 'awaiting_lease');

    forge.promoteCandidate(candidate.candidateId);
    const parsed = forge.runActiveInvoiceParser(customPayload);
    assert.equal(parsed.ok, true);
    assert.equal(parsed.value?.invoiceId, 'KRN-2026-888');
    assert.equal(parsed.value?.totalUsd, 742.5);
    assert.equal(parsed.value?.vendorId, 'VND-KRINGLE');
    assert.equal(parsed.value?.itemCount, 1);
  });
});
