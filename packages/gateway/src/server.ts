import { existsSync, readFileSync } from 'node:fs';
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { AetherClawGateway } from './dispatcher.js';
import { GatewayWsHub } from './ws-hub.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
// Works identically from tsx (src/) and compiled node (dist/src/)
const REPO_ROOT = __dirname.includes(`${path.sep}dist${path.sep}`)
  ? path.resolve(__dirname, '../../../..')
  : path.resolve(__dirname, '../../..');

// Zero-dependency .env loader so REQUESTY_API_KEY and AETHERCLAW_CLOUD_MODEL work automatically
const DOTENV_PATH = path.join(REPO_ROOT, '.env');
if (existsSync(DOTENV_PATH)) {
  for (const rawLine of readFileSync(DOTENV_PATH, 'utf-8').split('\n')) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const eq = line.indexOf('=');
    if (eq === -1) continue;
    const key = line.slice(0, eq).trim();
    let val = line.slice(eq + 1).trim();
    if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) {
      val = val.slice(1, -1);
    }
    if (key && process.env[key] === undefined) {
      process.env[key] = val;
    }
  }
}

const HOST = process.env.AETHERCLAW_GATEWAY_HOST ?? '127.0.0.1';
const PORT = Number(process.env.AETHERCLAW_GATEWAY_PORT ?? 8787);
const DATA_DIR = path.resolve(REPO_ROOT, process.env.AETHERCLAW_DATA_DIR ?? 'data');
const POLICY_PATH = path.resolve(
  REPO_ROOT,
  process.env.AETHERCLAW_POLICY_PATH ?? 'packages/policy/openshell.policy.json'
);
const LEDGER_PATH = path.join(DATA_DIR, 'flight-recorder.jsonl');

function setCors(res: ServerResponse): void {
  res.setHeader('access-control-allow-origin', '*');
  res.setHeader('access-control-allow-methods', 'GET,POST,OPTIONS');
  res.setHeader('access-control-allow-headers', 'content-type');
}

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  setCors(res);
  res.writeHead(status, { 'content-type': 'application/json; charset=utf-8' });
  res.end(JSON.stringify(body));
}

async function readJsonBody(req: IncomingMessage): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    total += buf.length;
    if (total > 262_144) {
      throw new Error('Request body exceeds 256KB OpenShell limit');
    }
    chunks.push(buf);
  }
  const raw = Buffer.concat(chunks).toString('utf-8').trim();
  if (!raw) return {};
  return JSON.parse(raw) as Record<string, unknown>;
}

export function createGatewayServer(gateway: AetherClawGateway) {
  const server = createServer(async (req, res) => {
    setCors(res);
    if (req.method === 'OPTIONS') {
      res.writeHead(204);
      res.end();
      return;
    }

    const url = new URL(req.url ?? '/', `http://${req.headers.host ?? '127.0.0.1'}`);
    const pathname = url.pathname;

    try {
      if (req.method === 'GET' && pathname === '/health') {
        const hb = gateway.nextHeartbeat();
        sendJson(res, 200, {
          ok: true,
          service: 'aetherclaw-gateway',
          status: hb.status,
          policyHash: hb.policyHash,
          ledgerValid: hb.ledgerValid,
          heartbeatSeq: hb.heartbeatSeq,
          activeSkillVersion: hb.activeSkillVersion,
        });
        return;
      }

      if (req.method === 'GET' && pathname === '/api/state') {
        sendJson(res, 200, gateway.getSnapshot());
        return;
      }

      if (req.method === 'GET' && pathname === '/api/policy') {
        sendJson(res, 200, {
          policy: gateway.enforcer.getPolicy(),
          policyHash: gateway.enforcer.getPolicyHash(),
        });
        return;
      }

      if (req.method === 'GET' && pathname === '/api/openshell/status') {
        sendJson(res, 200, await gateway.getOpenShellStatus());
        return;
      }

      if (req.method === 'POST' && pathname === '/api/openshell/run-task') {
        const resTask = await gateway.runtimeDriver.runAllowedTaskInSandbox();
        gateway.openclawRunner.recordExternalToolTrace(
          'POST /api/openshell/run-task',
          'openshell sandbox exec aetherclaw-sbx',
          resTask.stdout || resTask.stderr
        );
        sendJson(res, resTask.ok ? 200 : 500, resTask);
        return;
      }

      const vendorMemMatch = pathname.match(/^\/api\/memory\/vendor\/([^/]+)$/);
      if (req.method === 'GET' && vendorMemMatch) {
        const vendor = gateway.memory.lookupVendor(vendorMemMatch[1]);
        gateway.openclawRunner.recordExternalToolTrace(
          `GET /api/memory/vendor/${vendorMemMatch[1]}`,
          vendorMemMatch[1],
          vendor ? `trusted (${vendor.name})` : 'untrusted/unknown'
        );
        sendJson(res, 200, { found: Boolean(vendor), vendor });
        return;
      }

      const shipMemMatch = pathname.match(/^\/api\/memory\/shipment\/([^/]+)$/);
      if (req.method === 'GET' && shipMemMatch) {
        const shipment = gateway.memory.lookupShipment(shipMemMatch[1]);
        gateway.openclawRunner.recordExternalToolTrace(
          `GET /api/memory/shipment/${shipMemMatch[1]}`,
          shipMemMatch[1],
          shipment ? `${shipment.status} (${shipment.carrier})` : 'not found'
        );
        sendJson(res, 200, { found: Boolean(shipment), shipment });
        return;
      }

      if (req.method === 'GET' && pathname === '/api/openclaw/status') {
        sendJson(res, 200, await gateway.openclawRunner.getStatus());
        return;
      }

      if (req.method === 'GET' && pathname === '/api/openclaw/sessions') {
        sendJson(res, 200, { sessions: gateway.openclawRunner.listSessions() });
        return;
      }

      if (req.method === 'GET' && pathname === '/api/openclaw/transcript') {
        const md = gateway.openclawRunner.exportTranscriptMarkdown();
        res.writeHead(200, {
          'content-type': 'text/markdown; charset=utf-8',
          'content-disposition': 'attachment; filename="aetherclaw-openclaw-transcript.md"',
        });
        res.end(md);
        return;
      }

      if (req.method === 'POST' && pathname === '/api/openclaw/run') {
        const body = await readJsonBody(req);
        const prompt =
          typeof body.prompt === 'string' && body.prompt.trim().length > 0
            ? body.prompt.trim()
            : `Use your aetherclaw-openshell-deputy skill to triage this inbound vendor invoice end to end, then report back concisely. Invoice JSON: {"schema":"invoice.v1","invoice_id":"INV-2026-1041","vendor_id":"VND-NORTHSTAR","vendor_name":"NorthStar Workshop Supply","total_usd":1240.5,"currency":"USD","due_date":"2026-12-28","bank_domain":"billing.northstar-workshop.example","shipment_ref":"SHP-8821","items":[{"sku":"PINE-BOARD-48","qty":40,"unit_usd":18.5},{"sku":"BRASS-HINGE-SET","qty":25,"unit_usd":20.02}]}`;
        const session = await gateway.openclawRunner.runAgentTurn({
          prompt,
          modelOverride: typeof body.model === 'string' ? body.model : undefined,
        });
        gateway.emit('openclaw_session', session);
        sendJson(res, session.status === 'completed' ? 200 : 500, { session });
        return;
      }

      if (req.method === 'POST' && pathname === '/api/openclaw/webhook') {
        const body = await readJsonBody(req);
        const result = await gateway.ingestOpenClawWebhook(body);
        gateway.openclawRunner.recordExternalToolTrace(
          'POST /api/openclaw/webhook',
          JSON.stringify(body).slice(0, 120),
          `route=${String(result.route)}`
        );
        sendJson(res, 200, result);
        return;
      }

      if (req.method === 'POST' && pathname === '/api/sabotage/poisoned-model-patch') {
        sendJson(res, 201, gateway.injectPoisonedModelPatch());
        return;
      }

      if (req.method === 'POST' && pathname === '/api/attack-yourself') {
        const body = await readJsonBody(req);
        const rawInput = typeof body.input === 'string' ? body.input : '';
        sendJson(res, 201, await gateway.attackItYourself(rawInput));
        return;
      }

      if (req.method === 'POST' && pathname === '/api/sabotage/custom-drift') {
        const body = await readJsonBody(req);
        const payload =
          body.payload && typeof body.payload === 'object'
            ? (body.payload as Record<string, unknown>)
            : body;
        sendJson(res, 201, await gateway.injectCustomSchemaDrift(payload));
        return;
      }

      if (req.method === 'POST' && pathname === '/api/redteam/blitz') {
        sendJson(res, 200, await gateway.runRedTeamBlitz());
        return;
      }

      if (req.method === 'POST' && pathname === '/api/ledger/tamper-demo') {
        sendJson(res, 200, gateway.runTamperSimulation());
        return;
      }

      if (req.method === 'POST' && pathname === '/api/leases/register-operator-key') {
        const body = await readJsonBody(req);
        const keyId = typeof body.keyId === 'string' ? body.keyId : 'browser-webcrypto-op';
        const publicKeySpki = typeof body.publicKeySpki === 'string' ? body.publicKeySpki : '';
        gateway.ed25519Engine.registerOperatorPublicKey(keyId, publicKeySpki);
        sendJson(res, 200, { ok: true, keyId, authorityPublicKeyPem: gateway.ed25519Engine.getAuthorityPublicKeyPem() });
        return;
      }

      if (req.method === 'POST' && pathname === '/api/events/normal') {
        const body = await readJsonBody(req);
        const incident = await gateway.ingestWorkshopEvent(
          body.payload && typeof body.payload === 'object'
            ? (body.payload as Record<string, unknown>)
            : undefined
        );
        sendJson(res, 201, { incident });
        return;
      }

      if (req.method === 'POST' && pathname === '/api/sabotage/schema-drift') {
        const body = await readJsonBody(req);
        const result = await gateway.injectSchemaDrift({
          resetToV1First: body.resetToV1First !== false,
        });
        sendJson(res, 201, result);
        return;
      }

      if (req.method === 'POST' && pathname === '/api/sabotage/poisoned-payload') {
        const body = await readJsonBody(req);
        const incident = await gateway.injectPoisonedScamPayload(
          typeof body.scenarioId === 'string' ? body.scenarioId : undefined
        );
        sendJson(res, 201, { incident });
        return;
      }

      if (req.method === 'POST' && pathname === '/api/sabotage/latency-spike') {
        const incident = gateway.injectLatencySpike();
        sendJson(res, 201, { incident });
        return;
      }

      if (req.method === 'POST' && pathname === '/api/leases/request') {
        const body = await readJsonBody(req);
        const lease = gateway.requestApprovalLease(
          typeof body.candidateId === 'string' ? body.candidateId : undefined
        );
        sendJson(res, 201, { lease });
        return;
      }

      const edSignMatch = pathname.match(/^\/api\/leases\/([^/]+)\/sign-ed25519$/);
      if (req.method === 'POST' && edSignMatch) {
        const body = await readJsonBody(req);
        const result = gateway.verifyBrowserEd25519OperatorSignature({
          leaseId: edSignMatch[1],
          keyId: typeof body.keyId === 'string' ? body.keyId : 'browser-ed25519',
          publicKeySpkiBase64: typeof body.publicKeySpkiBase64 === 'string' ? body.publicKeySpkiBase64 : '',
          canonicalMessage: typeof body.canonicalMessage === 'string' ? body.canonicalMessage : '',
          signatureBase64: typeof body.signatureBase64 === 'string' ? body.signatureBase64 : '',
          suppliedDiffHash: typeof body.diffHash === 'string' ? body.diffHash : '',
        });
        sendJson(res, 200, result);
        return;
      }

      const signMatch = pathname.match(/^\/api\/leases\/([^/]+)\/sign$/);
      if (req.method === 'POST' && signMatch) {
        const body = await readJsonBody(req);
        const role =
          body.role === 'operator' || body.role === 'authority' || body.role === 'both'
            ? body.role
            : 'both';
        const diffHash = typeof body.diffHash === 'string' ? body.diffHash : '';
        const lease = gateway.signLease(signMatch[1], role, diffHash);
        sendJson(res, 200, { lease });
        return;
      }

      const approveMatch = pathname.match(/^\/api\/leases\/([^/]+)\/approve$/);
      if (req.method === 'POST' && approveMatch) {
        const body = await readJsonBody(req);
        const diffHash = typeof body.diffHash === 'string' ? body.diffHash : '';
        const result = gateway.approveAndHotSwap({
          leaseId: approveMatch[1],
          suppliedDiffHash: diffHash,
          autoDualSign: body.autoDualSign !== false,
        });
        sendJson(res, result.verification.valid ? 200 : 403, result);
        return;
      }

      const revokeMatch = pathname.match(/^\/api\/leases\/([^/]+)\/revoke$/);
      if (req.method === 'POST' && revokeMatch) {
        const lease = gateway.revokeLease(revokeMatch[1]);
        sendJson(res, 200, { lease });
        return;
      }

      if (req.method === 'GET' && pathname === '/api/ledger/verify') {
        sendJson(res, 200, gateway.verifyLedger());
        return;
      }

      if (req.method === 'GET' && pathname === '/api/ledger/receipts') {
        const limit = Number(url.searchParams.get('limit') ?? 120);
        sendJson(res, 200, {
          receipts: gateway.ledger.getRecentEntries(Math.min(Math.max(1, limit), 500)),
          headHash: gateway.ledger.getHeadHash(),
          total: gateway.ledger.getEntryCount(),
        });
        return;
      }

      const replayMatch = pathname.match(/^\/api\/incidents\/([^/]+)\/replay$/);
      if (req.method === 'GET' && replayMatch) {
        const format = url.searchParams.get('format') === 'tar.gz' ? 'tar.gz' : 'json';
        const artifact = gateway.exportReplay(replayMatch[1], format);
        res.writeHead(200, {
          'content-type': artifact.contentType,
          'content-disposition': `attachment; filename="${artifact.filename}"`,
          'cache-control': 'no-store',
        });
        res.end(artifact.body);
        return;
      }

      if (req.method === 'POST' && pathname === '/api/demo/reset') {
        sendJson(res, 200, gateway.resetDemoState());
        return;
      }

      sendJson(res, 404, { error: `Route not found: ${req.method} ${pathname}` });
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      sendJson(res, 400, { error: message });
    }
  });

  const wsHub = new GatewayWsHub(server, gateway, 1000);
  return { server, wsHub };
}

async function main(): Promise<void> {
  const gateway = new AetherClawGateway({
    policyPath: POLICY_PATH,
    ledgerPath: LEDGER_PATH,
  });

  // Seed one healthy Workshop Wonders event so War-Room opens with live telemetry right away
  await gateway.ingestWorkshopEvent();

  const { server, wsHub } = createGatewayServer(gateway);
  server.listen(PORT, HOST, () => {
    console.log(
      `[AETHERCLAW] Gateway listening on http://${HOST}:${PORT} (ws://${HOST}:${PORT}/ws)`
    );
    console.log(`[AETHERCLAW] OpenShell policy hash: ${gateway.enforcer.getPolicyHash().slice(0, 16)}…`);
    console.log(`[AETHERCLAW] Flight Recorder ledger: ${LEDGER_PATH}`);
  });

  const shutdown = () => {
    wsHub.close();
    server.close(() => process.exit(0));
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}

const isEntrypoint = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isEntrypoint) {
  main().catch((err) => {
    console.error('[AETHERCLAW] Fatal gateway error:', err);
    process.exit(1);
  });
}
