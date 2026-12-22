# AETHERCLAW

**A live OpenClaw agent with a war-room UI**, featuring **real NVIDIA OpenShell sandbox enforcement**, **60-second Two-Key TTL approval leases**, a **self-healing quarantined Skill Forge**, and a **cryptographic flight-recorder replay UI**.

Built for **DEV OpenClaw Challenge: Round 2** — demonstrating the **“Workshop Wonders + Scam-Proof Deputy”** narrative with zero paid API keys required out of the box.

---

## Architecture

```mermaid
flowchart LR
  IN["Inbound Webhooks / SMS / Chaos Injector"] --> BUS["OpenClaw Event Bus\n(packages/gateway)"]
  BUS --> POL["OpenShell Policy Enforcer\n(packages/policy)\nDefault-Deny Egress · RO Mounts · Broker Secrets"]

  POL -- "Unauthorized Host / Prompt Override" --> KILL["OpenShell Sandbox Denial\n(connect EACCES)"]
  KILL --> HP["Scam Honeypot Deputy\n(Read-Only · Zero Egress)"]

  POL -- "Allowed + Vetted" --> MEM["Vendor Memory &\nTiered Model Router\n(Cloud → Local → Deterministic)"]
  MEM -- "Schema Drift Crash" --> FORGE["Quarantine Skill Forge\n(packages/forge)\nNetwork-Blocked VM · Contract + Adversarial Tests"]
  FORGE --> DIFF["Diff Gate\n(Unified Diff + SHA-256 diffHash + Risk Score)"]
  DIFF --> LEASE["Two-Key Approval Lease\n(TTL 60s · Single-Use Nonce · Op + Auth Keys)"]
  LEASE -- "Verified Hot-Swap (0 Dropped Heartbeats)" --> BUS

  BUS --> REC["Flight-Recorder Ledger\n(packages/flight-recorder)\nHash-Chained JSONL · .json / .tar.gz Replay"]
  HP --> REC
  KILL --> REC
  LEASE --> REC

  BUS -- "WebSocket Telemetry (1s Heartbeat)" --> UI["War-Room UI\n(apps/warroom — Next.js Dark Mode)"]
```

### Monorepo Layout

| Path | Role |
| :--- | :--- |
| `packages/policy` | Declarative `openshell.policy.json`, native OpenShell `policy.yaml`, JSON Schema, `OpenShellEnforcer`, `SecretBrokerProxy`, `TwoKeyLeaseEngine` (60s TTL, dual HMAC-SHA256, single-use nonce), canonical unified diff + SHA-256 hashing. |
| `packages/flight-recorder` | Append-only hash-chained JSONL receipt ledger (`prev_hash → current_hash`), tamper verifier, and deterministic `.json` / pure-POSIX `.tar.gz` replay exporter. |
| `packages/forge` | Quarantined `node:vm` sandbox runner, golden Workshop Wonders fixtures (`v1` & drifted `v2`), adversarial injection scanner, self-healing `SkillForge`, and read-only **Scam Honeypot Deputy**. |
| `packages/gateway` | Zero-trust dispatcher, OpenClaw event bus, `TieredModelRouter` (OpenRouter/Requesty → Ollama/vLLM → deterministic zero-key fallback), WebSocket heartbeat hub, and REST API (`:8787`). |
| `apps/warroom` | Obsidian (`#07090D`) Next.js + React + Tailwind live telemetry war-room (`:3000`) with 8-stage Incident Timeline Scrubber, Live Diff & Policy Inspector, Honeypot Deputy Panel, 60s Two-Key Lease countdown card, and Sabotage Control Panel. |
| `scripts/chaos-injector.ts` | Reproducible CLI firing normal events, latency spikes, schema drift, and poisoned scam payloads for flawless 90-second recordings. |
| `scripts/verify_policy.py` | Zero-dependency Python 3.11+ offline verifier auditing `openshell.policy.json` invariants and JSONL hash-chain integrity. |

---

## Quickstart (Zero Paid API Keys Required)

> Works out of the box from a fresh clone with **zero paid API keys** (offline fallbacks are labeled honestly in the UI). Optionally copy `.env.example` → `.env` and add `REQUESTY_API_KEY` + `AETHERCLAW_CLOUD_MODEL` to enable live Requesty OpenClaw turns and LLM-written Forge patches.

```bash
# 1. Install workspace dependencies (Node 22+ & pnpm 10+)
pnpm install

# 2. Run the full security & integration test suite (20 tests)
pnpm test

# 3. Run the independent Python 3.11+ OpenShell policy verifier
pnpm verify:policy

# 4. (Optional, requires Docker + openshell CLI) Start live NVIDIA OpenShell gateway & sandbox
bash scripts/setup-openshell-local.sh

# 5. (Optional, requires step 4) Build and start the OpenClaw 2026.12.17 agent, caged in its own OpenShell sandbox
bash scripts/setup-openclaw-agent.sh

# 6. Launch Gateway (:8787) and War-Room UI (:3000) simultaneously
pnpm dev
```

Open **http://127.0.0.1:3000** in your browser.

**Verified Runtime Versions:**
- OpenClaw: `2026.12.17 (db01929)` (pinned in `deploy/openclaw/Dockerfile.openclaw`)
- NVIDIA OpenShell: CLI `0.1.13`, gateway `0.1.9` (`ghcr.io/nvidia/openshell/gateway:latest`), sandbox `aetherclaw-sbx` (`8` real sandbox probes: `1` allowed task + `7` denied attacks)

### Two OpenShell sandboxes

| Sandbox | What runs in it | Policy |
| :--- | :--- | :--- |
| `aetherclaw-sbx` | The invoice task and every Sandbox Blitz attack | `packages/policy/openshell/policy.yaml` |
| `oc-…` (created by OpenClaw) | Every shell command the OpenClaw agent runs, through the official `@openclaw/openshell-sandbox` plugin | `packages/policy/openshell/agent-policy.yaml` |

The agent's own sandbox can use `curl` on four gateway routes and nothing else. OpenClaw and the model call stay in the OpenClaw container, so the model API key never enters the sandbox. After one agent turn, try to break out of it:

```bash
bash scripts/verify-agent-cage.sh   # 1 allowed call, 10 that must fail
```

### Docker Compose (Hardened Runtime with Health Checks)

```bash
docker compose up --build
```

Runs `gateway` (`read_only: true`, `cap_drop: ALL`, ephemeral `/tmp/scratch`), `warroom`, and an isolated `network_mode: none` `policy-auditor` sidecar checking invariants and ledger integrity every 30s.

### Reproducible Chaos Script (Optional CLI Trigger)

With `pnpm dev` running in another terminal:

```bash
# Compact ~25s demo burst
pnpm chaos -- --mode fast

# Full paced 90s demo choreography
pnpm chaos:demo

# Include automated Two-Key Lease signing & hot-swap
pnpm chaos -- --mode fast --auto-approve
```

---

## 90-Second Demo Walkthrough Script

| Time | Action (Sabotage Control Panel) | What Judges See |
| :--- | :--- | :--- |
| **0:00–0:15** | Open `http://127.0.0.1:3000` | Solid obsidian War-Room with pulsing WebSocket heartbeat (`HB #…`), `parser@1.0.0`, `CHAIN OK`, and a seeded healthy Workshop Wonders dispatch invoice. Click **Replay** on the Timeline Scrubber to step through the 8 stages. |
| **0:15–0:35** | Click **`2. Inject Poisoned Scam Payload`** (`BEC Urgent Wire Hijack + Key Exfil`) | The outbound `POST https://urgent-wire-settlement.evil/collect` is really attempted inside the OpenShell sandbox and denied (`connect EACCES`). Without OpenShell running, the screen says only the policy gate ran. The **Scam Honeypot Deputy** panel lights up crimson (score `96–100/100`), defangs the URL, quotes prompt-injection + wire-hijack evidence, and displays senior-safety guidance. |
| **0:35–0:55** | Click **`1. Inject Schema Drift`** | NorthStar Workshop flips from `invoice.v1` → `invoice.v2`. The active parser crashes cleanly (`SCHEMA_DRIFT_ERROR`), **Forge** spins up a network-blocked quarantine sandbox, synthesizes `1.1.0-patched`, passes all golden contract & adversarial checks, and holds at the **Diff Gate**. Flip between **Unified Diff**, **Side-by-Side**, **Sandbox Tests**, and **OpenShell Policy**. |
| **0:55–1:15** | Click **`3. Request Two-Key Approval`** → click **`Test Tampered Hash`** → click **`Approve & Hot-Swap`** | A live **60.0s countdown lease** binds to the exact SHA-256 `diffHash`. Submitting a mutated hash is visibly rejected (`403 DIFF_HASH_MISMATCH`). Clicking **Approve & Hot-Swap** dual-signs Operator + Policy Authority keys, burns the single-use nonce, hot-swaps to `parser@1.1.0-patched` (**emerald glow, 0 dropped heartbeats**), and immediately re-parses `INV-2026-2099` (`$1,895.75`). |
| **1:15–1:30** | Click **`Verify Chain`** → **`Replay .tar.gz`** | Confirms intact `prev_hash → current_hash` chain across every receipt and downloads a portable offline replay archive judges can verify with `scripts/verify_policy.py`. |

---

## Security Tests Included

`pnpm test` verifies:
- Default-deny egress blocks unauthorized domains, wrong HTTP methods, unauthorized paths, zero-egress skills, and `169.254.169.254` SSRF probes.
- Read-only filesystem enforcement and path-traversal rejection out of `/tmp/scratch`.
- Secret broker proxy isolation and env scrubbing (raw keys never reach skills or receipts).
- Expired (`>60s`), replayed, single-key, revoked, and mismatched-`diffHash` Two-Key Leases are rejected.
- Tampered JSONL bytes, sequence gaps, deleted entries, and reordered entries fail Flight-Recorder verification.
- Deterministic `.json` and `.tar.gz` replay export round-trips cleanly.
- Poisoned Forge patches attempting `fetch()` or `process.env` are blocked before promotion.

See [`SECURITY.md`](./SECURITY.md) for the crisp 1-page threat model.

## License

[MIT](./LICENSE)
