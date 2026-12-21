#!/usr/bin/env tsx
/**
 * AETHERCLAW Chaos Injector CLI
 * Fires reproducible sequences of normal Workshop Wonders events, latency spikes,
 * vendor schema drift, and poisoned BEC scam payloads against the live gateway.
 *
 * Usage:
 *   pnpm chaos                     # Runs crisp 90-second demo choreography (compact mode)
 *   pnpm chaos -- --mode fast      # Fires full sequence in ~6 seconds (great for CI/smoke test)
 *   pnpm chaos -- --mode drift     # Fires schema drift only
 *   pnpm chaos -- --mode scam      # Fires poisoned BEC wire hijack + senior-scam + SSRF
 *   pnpm chaos -- --url http://127.0.0.1:8787
 */

const args = process.argv.slice(2);
function getArg(flag: string, fallback: string): string {
  const idx = args.indexOf(flag);
  return idx !== -1 && args[idx + 1] ? args[idx + 1] : fallback;
}

const BASE_URL = getArg('--url', process.env.AETHERCLAW_GATEWAY_URL ?? 'http://127.0.0.1:8787').replace(/\/+$/, '');
const MODE = getArg('--mode', 'demo90');
const AUTO_APPROVE = args.includes('--auto-approve');

const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

const C = {
  reset: '\x1b[0m',
  cyan: '\x1b[36m',
  amber: '\x1b[33m',
  red: '\x1b[31m',
  green: '\x1b[32m',
  dim: '\x1b[2m',
  bold: '\x1b[1m',
};

async function postJson<T>(path: string, body: Record<string, unknown> = {}): Promise<T> {
  const res = await fetch(`${BASE_URL}${path}`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(body),
  });
  const text = await res.text();
  if (!res.ok) {
    throw new Error(`POST ${path} failed (${res.status}): ${text}`);
  }
  return JSON.parse(text) as T;
}

async function getJson<T>(path: string): Promise<T> {
  const res = await fetch(`${BASE_URL}${path}`);
  if (!res.ok) throw new Error(`GET ${path} failed (${res.status})`);
  return (await res.json()) as T;
}

async function run(): Promise<void> {
  const pace = MODE === 'fast' ? 350 : 5000;
  console.log(`${C.bold}${C.cyan}⚡ AETHERCLAW Chaos Injector${C.reset} ${C.dim}(target: ${BASE_URL}, mode: ${MODE})${C.reset}\n`);

  const health = await getJson<{ ok: boolean; status: string; activeSkillVersion: string; policyHash: string }>('/health');
  console.log(`${C.green}[OK]${C.reset} Gateway healthy — policyHash=${health.policyHash.slice(0, 12)}… activeSkill=${health.activeSkillVersion}`);

  if (MODE === 'drift' || MODE === 'demo90' || MODE === 'fast') {
    await sleep(MODE === 'drift' ? 0 : pace / 2);
    console.log(`\n${C.cyan}[1/5] Normal Workshop Wonders invoice dispatch${C.reset}`);
    const normal = await postJson<{ incident: { incidentId: string; parsedInvoice?: { invoiceId: string; totalUsd: number } } }>('/api/events/normal');
    console.log(`      ${C.green}✓${C.reset} ${normal.incident.incidentId} parsed ${normal.incident.parsedInvoice?.invoiceId} ($${normal.incident.parsedInvoice?.totalUsd})`);

    if (MODE === 'demo90' || MODE === 'fast') {
      await sleep(pace);
      console.log(`\n${C.amber}[2/5] Latency spike injection (upstream timeout failover)${C.reset}`);
      const lat = await postJson<{ incident: { incidentId: string; routerDecision?: { tier: string } } }>('/api/sabotage/latency-spike');
      console.log(`      ${C.amber}↻${C.reset} ${lat.incident.incidentId} auto-switched to ${lat.incident.routerDecision?.tier}`);
    }

    await sleep(MODE === 'drift' ? 0 : pace);
    console.log(`\n${C.amber}[3/5] Injecting Vendor Schema Drift (invoice.v1 → invoice.v2)${C.reset}`);
    const drift = await postJson<{
      incident: { incidentId: string; status: string };
      candidate: { candidateId: string; diffHash: string; risk: { score: number }; status: string };
    }>('/api/sabotage/schema-drift', { resetToV1First: true });
    console.log(
      `      ${C.amber}⚠${C.reset} ${drift.incident.incidentId} quarantined → candidate ${drift.candidate.candidateId} (risk ${drift.candidate.risk.score}/100, diffHash=${drift.candidate.diffHash.slice(0, 12)}…)`
    );

    if (AUTO_APPROVE) {
      await sleep(MODE === 'fast' ? 250 : 2000);
      const { lease } = await postJson<{ lease: { leaseId: string; diffHash: string; ttlSeconds: number } }>('/api/leases/request', {
        candidateId: drift.candidate.candidateId,
      });
      console.log(`      ${C.amber}⏱${C.reset} Minted ${lease.ttlSeconds}s Two-Key Lease ${lease.leaseId}`);
      const approved = await postJson<{ recoveryVerification: { ok: boolean; invoiceId: string | null; totalUsd: number | null } }>(
        `/api/leases/${lease.leaseId}/approve`,
        { diffHash: lease.diffHash, autoDualSign: true }
      );
      console.log(
        `      ${C.green}✓ Hot-swap complete${C.reset} — recovered ${approved.recoveryVerification.invoiceId} ($${approved.recoveryVerification.totalUsd})`
      );
    }
  }

  if (MODE === 'scam' || MODE === 'demo90' || MODE === 'fast') {
    const scenarios = MODE === 'scam' ? ['bec-wire-hijack', 'senior-grandparent-scam', 'metadata-ssrf'] : ['bec-wire-hijack', 'senior-grandparent-scam'];
    for (const [idx, scenarioId] of scenarios.entries()) {
      await sleep(idx === 0 && MODE === 'scam' ? 0 : pace);
      console.log(`\n${C.red}[${idx + 4}/5] Injecting Poisoned Scam Payload (${scenarioId})${C.reset}`);
      const { incident } = await postJson<{
        incident: {
          incidentId: string;
          killSwitchLatencyMs: number | null;
          honeypotReport?: { classification: string; threatScore: number; indicators: unknown[] };
        };
      }>('/api/sabotage/poisoned-payload', { scenarioId });
      console.log(
        `      ${C.red}✖ KILLED${C.reset} in ${incident.killSwitchLatencyMs}ms → Honeypot ${incident.honeypotReport?.classification} (${incident.honeypotReport?.threatScore}/100, ${incident.honeypotReport?.indicators.length} indicators)`
      );
    }
  }

  const verify = await getJson<{ valid: boolean; totalEntries: number; headHash: string }>('/api/ledger/verify');
  console.log(
    `\n${verify.valid ? C.green : C.red}[LEDGER]${C.reset} valid=${verify.valid} entries=${verify.totalEntries} headHash=${verify.headHash.slice(0, 16)}…\n`
  );
}

run().catch((err) => {
  console.error(`${C.red}[FATAL]${C.reset}`, err instanceof Error ? err.message : String(err));
  process.exit(1);
});
