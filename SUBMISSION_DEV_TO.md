*This is a submission for the [OpenClaw Challenge: Round 2](https://dev.to/challenges/openclaw-2026-12-16).*

**Suggested Title:** `AETHERCLAW: Self-Healing OpenClaw Gateway & Live War-Room Secured by NVIDIA OpenShell`  
**Required Tag:** `#openclawchallenge`  
**Suggested Extra Tags:** `openshell`, `security`, `ai`

---

## What it does

**AETHERCLAW** is a zero-trust autonomous dispatch monitor, invoice self-healer, and scam-defense deputy built for small teams and families ("Workshop Wonders" meets "Scam-Proof Deputy").

When autonomous OpenClaw agents ingest external vendor webhooks, urgent emails, or SMS relays, three real failures happen in production:
1. **Prompt injection & invoice-hijacking scams** try to trick the agent into leaking API keys or wiring money to a lookalike domain.
2. **Mid-stream vendor schema drift** crashes brittle parsers and halts operations.
3. **Unverified self-modification** risks promoting poisoned skill code directly into a live gateway.

AETHERCLAW eliminates all three without trusting an LLM to police itself:
- **Kills unauthorized egress before bytes leave the sandbox** (`exitCode 137`, verified with a live **0-packet / 0-byte local TCP sink proof**).
- **Quarantines social-engineering & senior-targeted scams** inside a read-only, zero-egress **Scam Honeypot Deputy** that defangs attacker URLs, quotes exact evidence, and prints plain-English safety guidance.
- **Self-heals unknown vendor schemas dynamically** — paste *any* novel vendor JSON payload and Forge infers the mapping, synthesizes a zero-egress parser, passes contract + adversarial tests inside quarantine, and binds the unified diff to a canonical SHA-256 `diffHash`.
- **Gates hot-swaps behind 60-second Two-Key Approval Leases** (including detached **browser WebCrypto Ed25519** Operator signing so the gateway never holds the Operator private key, single-use nonces, and live `DIFF_HASH_MISMATCH` rejection).
- **Seals every action in a tamper-evident Flight Recorder** — append-only SHA-256 hash-chained JSONL ledger independently verified by a zero-dependency Python 3 verifier and exportable as `.json` / POSIX `.tar.gz` replay bundles.

## How it works

**Where OpenClaw fits:** AETHERCLAW ships a native OpenClaw skill and plugin manifest (`openclaw/SKILL.md`, `openclaw/openclaw.plugin.json`, `openclaw/openclaw.example.json`) plus a live `POST /api/openclaw/webhook` adapter. OpenClaw coordinates inbound dispatch/invoice events, tool routing, vendor-memory lookups, and quarantined recovery workflows — while **NVIDIA OpenShell** provides the deterministic security boundary (`packages/policy/openshell/policy.yaml`).

**Tiered Model Router (Requesty primary):**
1. **Requesty** (`https://router.requesty.ai/v1`, `REQUESTY_API_KEY`) — primary cloud gateway
2. **OpenRouter** (`https://openrouter.ai/api/v1`) — secondary cloud fallback
3. **Local OpenAI-compatible** (Ollama / vLLM on `127.0.0.1:11434/v1`)
4. **Deterministic zero-key analyzer** — 100% offline-safe fallback so judges can run `pnpm dev` with zero paid API keys

**How judges can try it (zero paid keys required):**
```bash
git clone https://github.com/cheesygrin/aetherclaw.git
cd aetherclaw
pnpm install
pnpm test
pnpm verify:policy
pnpm dev
```
Open **http://127.0.0.1:3000** and click through the **Sabotage Control Panel** and **Judge Proof Lab** (`10-Vector Blitz`, `Custom Drift JSON`, `OpenShell YAML`, `Simulate Tamper`, `Verify .json Replay`). No login required.

## Demo

<!-- INSERT YOUR 90-SECOND DEMO VIDEO LINK / EMBED HERE -->

**90-Second Recording Shot List:**
- **0:00–0:10:** Full War-Room hero frame showing live animated **OpenShell Enforcement Topology**, pulsing heartbeat, and backend badge.
- **0:10–0:25:** Click **`10-Vector Blitz`** → `10/10 BLOCKED` and live TCP sink proof (`0 pkts / 0 bytes`, `EPERM`).
- **0:25–0:40:** Click **`2. Inject Poisoned Scam Payload`** (`BEC Urgent Wire Hijack + Key Exfil`) → killed before socket (`EXIT 137`, `<0.1ms`) + **Scam Honeypot Deputy** (`100/100`) + Senior-Safety Guidance.
- **0:40–0:58:** Open **`Custom Drift JSON`** → click **`SYNTHESIZE PARSER FOR THIS JSON LIVE`** → Forge heals `kringle.billing.v9` into `1.2.0-dynamic` (`5/5` tests green, `Adversarial: CLEAN`).
- **0:58–1:18:** Click **`3. Request Two-Key Approval`** → **`Test Tampered Hash`** (`DIFF_HASH_MISMATCH`) → **`Key 1: Operator Ed25519 (Browser Sign)`** → **`Key 2: Policy Auth`** → **`Approve & Hot-Swap`** (emerald `parser@1.2.0-dynamic`, zero dropped heartbeats).
- **1:18–1:30:** Click **`Simulate Tamper`** (`CURRENT_HASH_MISMATCH` caught on scratch copy), click **`Verify Chain`**, and show `openshell policy lint packages/policy/openshell/policy.yaml` passing in your terminal (`Policy is valid (offline)`).

## Track

**Main Track:** **A Clawmas Miracle**

AETHERCLAW pushes past passive "chat wrappers" by treating autonomous agents as untrusted workloads that still *heal themselves live*: catching arbitrary unknown JSON schema drift, generating & verifying a zero-egress replacement inside quarantine, requiring detached browser Ed25519 two-key authorization bound to the exact diff hash, and hot-swapping with zero dropped heartbeats — all backed by a cross-language cryptographic flight recorder.

## North Pole Security: NVIDIA OpenShell Award

**I am entering the North Pole Security: Best Implementation of NVIDIA OpenShell award.**

- Native **`version: 1` OpenShell policy** ([`packages/policy/openshell/policy.yaml`](https://github.com/cheesygrin/aetherclaw/blob/main/packages/policy/openshell/policy.yaml)) with `landlock: hard_requirement`, read-only system/skill mounts, ephemeral `/sandbox/scratch` & `/tmp`, and binary-scoped REST `network_policies` for Requesty and NorthStar Workshop endpoints.
- Validated offline with **`openshell 0.1.13`**:
  ```
  $ openshell policy lint packages/policy/openshell/policy.yaml
  Policy is valid (offline): packages/policy/openshell/policy.yaml
  ```
- Dynamic policy-to-YAML compiler (`compileToOpenShellYaml` in `packages/policy/src/openshell-yaml.ts`).
- Runtime driver (`packages/gateway/src/openshell-driver.ts`) that detects `openshell --version`, `openshell status`, and runs `openshell policy lint`, while enforcing real macOS `/usr/bin/sandbox-exec` Seatbelt kernel socket-kills (`0 pkts / 0 bytes`, `EPERM`) on local MacBook runs when no OpenShell gateway endpoint is attached.

### OpenShell feedback

**What worked particularly well:**
- `openshell policy lint` works completely offline with zero gateway setup and gave an immediately actionable error message catching an invalid `tls: terminate` value in our `version: 1` YAML (letting us omit it for automatic TLS termination and pass cleanly).
- Binary-scoped `network_policies` paired with `landlock: hard_requirement` fits cleanly with zero-trust endpoint authorization models.

**Where I encountered friction / what could be improved:**
- First-time macOS setup via `brew install openshell` installs the CLI (`0.1.13`) cleanly, but `openshell status` reports `No gateway configured` until a user manually runs `openshell gateway add <endpoint>` or starts a local gateway service — an interactive one-command local quickstart (`openshell dev` or `openshell up`) and clearer schema docs for `tls` defaults would remove setup friction.

**Survey completed reminder:** Submit the official survey at https://dev.to/survey/openshell-feedback-survey-9c7dbf60 before **December 23, 2026 at 11:59 PM PST** (required for DGX Spark eligibility).

## Setup

Public GitHub repository: **https://github.com/cheesygrin/aetherclaw**

- **Requirements:** Node.js 22+, `pnpm` 10+, Python 3.11+ (optional `openshell` CLI for policy linting/gateway integration).
- **CI:** GitHub Actions runs `pnpm build`, `pnpm test`, `pnpm verify:policy`, and TypeScript strict checks on every push.
- **Zero credentials needed:** Copy `.env.example` → `.env` only if you want live Requesty (`REQUESTY_API_KEY`), OpenRouter, or local Ollama/vLLM routing.

## Agent Session

**Disclosures:**
- **Model provider:** Optional Requesty (`router.requesty.ai/v1`), OpenRouter, or local Ollama/vLLM; defaults to deterministic zero-key mode with no required paid service.
- **Third-party packages:** Next.js 15, React 19, Tailwind CSS v4, `lucide-react`, `ws`, TypeScript, `tsx`, Node.js built-ins (`node:crypto`, `node:vm`, `node:zlib`, `node:test`), and Python 3 stdlib only.
- **Pre-existing work / private data:** Built specifically for the December 2026 OpenClaw Challenge: Round 2; uses synthetic Workshop Wonders fixtures only — zero private data, credentials, or personal keys committed.
- **Assistance:** Architected and built collaboratively with Google Antigravity.
