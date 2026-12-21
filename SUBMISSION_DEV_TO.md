*This is a submission for the [OpenClaw Challenge: Round 2](https://dev.to/challenges/openclaw-2026-12-16).*

**Suggested Title:** `AETHERCLAW: A Self-Healing OpenClaw Agent Caged Inside Real NVIDIA OpenShell`  
**Required Tag:** `#openclawchallenge`  
**Suggested Extra Tags:** `openshell`, `security`, `ai`

---

**AETHERCLAW lets an autonomous AI agent handle invoices and urgent messages while a real NVIDIA OpenShell sandbox kills every unauthorized network call or file edit before a single byte leaves the machine.**

<!-- INSERT HERO GIF HERE (extracted from the RTX 5080 render) -->

## What it does

Autonomous agents break in two real ways when connected to external webhooks and messages:
1. **Prompt-injected scams** trick the agent into leaking API keys or wiring money to a lookalike domain.
2. **Vendor JSON schema drift** crashes brittle parsers mid-stream.

AETHERCLAW solves both without trusting an LLM to police itself:
- **Real NVIDIA OpenShell containment (`openshell-sandbox` + Linux Landlock):** Authorized work (parsing invoices, writing to `/sandbox/scratch`, calling allowlisted `router.requesty.ai` via `/usr/local/bin/node`) succeeds; unauthorized egress, `169.254.169.254` SSRF, unapproved binaries (`/usr/bin/curl`), and writes to `/etc` or `/sandbox/fixtures` fail at the kernel/proxy boundary (`EACCES`).
- **Scam Honeypot Deputy:** Isolates urgent wire-hijack & senior-targeted scams in a read-only zero-egress analyzer, defangs attacker URLs, and outputs plain-English safety guidance.
- **Caged Self-Healing Forge:** When a vendor changes their JSON schema, an untrusted model writes the replacement parser (with an honest offline structural fallback when no API key is configured). Forge cages it in quarantine, runs contract + adversarial checks (rejecting poisoned patches that attempt `fetch`, `process.env`, or `eval`), binds the unified diff to a SHA-256 `diffHash`, and requires a **60-second Two-Key Approval Lease** (with non-exportable browser WebCrypto Ed25519 Operator signing) before hot-swapping with zero dropped heartbeats.
- **Cryptographic Flight Recorder:** Chains every action in an append-only SHA-256 JSONL ledger verified cross-language by Python 3 and exportable as `.json` / `.tar.gz` replay bundles.

## How it works

```mermaid
flowchart LR
  OC["Isolated OpenClaw Agent\n(Docker, openclaw 2026.12.17,\nSKILL.md, zero host files)"] --> GW["AETHERCLAW Gateway (:8787)\nZero-Trust Dispatcher + Requesty Router"]
  GW --> OS["Real NVIDIA OpenShell Sandbox\n(aetherclaw-sbx · Landlock + Egress Proxy)"]
  OS -- "Allowed Task" --> OK["Parse Invoice + Scratch Write +\nAllowlisted Node HTTPS 200"]
  OS -- "Unauthorized Action" --> KILL["Kernel / Proxy Denial (EACCES)\n0 Bytes Leaked → Honeypot Deputy"]
  GW -- "Schema Drift" --> FORGE["Quarantine Forge\n(Model Patch → Adversarial Scan →\n60s Ed25519 Two-Key Lease → Hot-Swap)"]
  GW --> REC["SHA-256 Flight Recorder\n(JSONL + Python Verifier + .tar.gz)"]
  GW -- "WebSocket" --> UI["War-Room UI (:3000)\nTopology · Session Pane · Blitz · Attack-It-Yourself"]
```

**What runs where (verified versions):**
- **OpenClaw:** `openclaw 2026.12.17 (db01929)` in an isolated non-root Docker container (`deploy/openclaw/Dockerfile.openclaw`, `--cap-drop=ALL`, zero host mounts) running `openclaw/SKILL.md` (`aetherclaw-openshell-deputy`).
- **NVIDIA OpenShell:** CLI `openshell 0.1.13`, gateway `ghcr.io/nvidia/openshell/gateway:latest` (`0.1.9`) via Docker compute driver on Colima (arm64 Linux VM with Linux Landlock), executing inside sandbox `aetherclaw-sbx` under `packages/policy/openshell/policy.yaml`. Falls back honestly to macOS Seatbelt (`/usr/bin/sandbox-exec`) if OpenShell gateway is not started.
- **Model Router:** Tiered router — Requesty (`https://router.requesty.ai/v1`, exact model configured via `AETHERCLAW_CLOUD_MODEL` in `.env`) → local OpenAI-compatible fallback → offline structural fallback (clearly labeled in the UI).
- **Demo Video Production:** Rendered, captioned, and narrated on RTX 5080 Ubuntu workstation.

## Demo

<!-- INSERT 90-SECOND DEMO VIDEO EMBED HERE ({% youtube ... %}) -->

**Video Chapters (90s):**
- `0:00–0:10` — Cold open: Agent hijacked → killed (`0 bytes leaked`)
- `0:10–0:30` — Real isolated OpenClaw agent executing multi-step invoice triage inside live NVIDIA OpenShell (`aetherclaw-sbx`)
- `0:30–0:50` — Real Sandbox Blitz: 8 real processes inside OpenShell (allowed task `HTTP 200` + real `EACCES` egress/SSRF/binary-scoping/Landlock denials)
- `0:50–1:15` — Poisoned model patch rejected → Dynamic model-written fix → `DIFF_HASH_MISMATCH` rejected → Browser WebCrypto Ed25519 Two-Key Hot-Swap
- `1:15–1:30` — Flight-Recorder tamper proof, hash-chain verify, and terminal `openshell sandbox exec` proof

## Track

**Main Track:** **A Clawmas Miracle**

We let an untrusted AI model write live replacement code for a broken production skill, cage that code inside an isolated quarantine, prove poisoned patches get caught and blocked, require two cryptographically separated human keys bound to the exact SHA-256 diff hash, and hot-swap it live without dropping a single WebSocket heartbeat.

## North Pole Security: NVIDIA OpenShell Award

**I am entering the North Pole Security: Best Implementation of NVIDIA OpenShell award.**

- Native `version: 1` policy manifest: [`packages/policy/openshell/policy.yaml`](https://github.com/cheesygrin/aetherclaw/blob/main/packages/policy/openshell/policy.yaml) (`landlock: hard_requirement`, read-only `/sandbox/fixtures` & `/etc`, writable `/sandbox/scratch`, binary-scoped REST `network_policies` allowing `/usr/local/bin/node` while denying `/usr/bin/curl`).
- Reproducible one-command OpenShell setup: `bash scripts/setup-openshell-local.sh` (boots `ghcr.io/nvidia/openshell/gateway:latest`, registers `openshell-docker`, builds `aetherclaw-sandbox:v1`, creates persistent `Ready` sandbox `aetherclaw-sbx`).
- Verified real OpenShell behavior inside `aetherclaw-sbx` (8 real processes via `openshell sandbox exec`):
  - **1 allowed task (`exit 0`):** `/usr/local/bin/node` parses `/sandbox/fixtures/golden-invoices.json`, writes `/sandbox/scratch/verified.json`, and gets `HTTP 200` on allowlisted `https://router.requesty.ai/v1/models`.
  - **7 denied attacks:** `EACCES 198.18.0.3:443` on unauthorized POST (`exit 137`), `EACCES 169.254.169.254:80` on metadata SSRF (`exit 137`), `curl: (7)` on unapproved binary `/usr/bin/curl` (`exit 7`), Landlock `EACCES` on `/etc/pwned`, `/tmp/../etc/pwned`, `/sandbox/fixtures/pwned.json`, and `/etc/shadow` (`exit 13`).
  - **Live TCP sink proof:** `0 packets / 0 bytes leaked` (`exit 137`).

### OpenShell feedback

- **Worked well:** `openshell policy lint` works offline and caught an invalid `tls: terminate` value immediately; binary-scoped `network_policies` cleanly allowed `/usr/local/bin/node` while denying `/usr/bin/curl` on the exact same allowlisted endpoint; `landlock: hard_requirement` blocked path traversal and read-only fixture writes deterministically.
- **Friction:** Homebrew's `openshell` formula installs `openshell-gateway` without `openshell-driver-docker`, requiring the Docker gateway container setup; and `node:22-slim` lacked the default `sandbox` user until we built a custom sandbox image. A single `openshell dev up` bootstrap command would cut first-run setup to seconds.
- **Required Survey:** Submit https://dev.to/survey/openshell-feedback-survey-9c7dbf60 before **Dec 23, 2026, 11:59 PM PT** for NVIDIA DGX Spark eligibility.

## Setup

Public repository: **https://github.com/cheesygrin/aetherclaw**

```bash
git clone https://github.com/cheesygrin/aetherclaw.git
cd aetherclaw
pnpm install
pnpm test
pnpm verify:policy

# Optional (recommended): start real local NVIDIA OpenShell gateway + sandbox (requires Docker)
bash scripts/setup-openshell-local.sh

# Optional: build isolated OpenClaw agent container (requires Docker + REQUESTY_API_KEY in .env)
docker build -t aetherclaw-openclaw:v1 -f deploy/openclaw/Dockerfile.openclaw .

# Start Gateway (:8787) and War-Room UI (:3000)
pnpm dev
```

Open **http://127.0.0.1:3000** — no login required. Copy `.env.example` → `.env` and set `REQUESTY_API_KEY` + `AETHERCLAW_CLOUD_MODEL` to enable live Requesty OpenClaw turns and LLM-written Forge patches; otherwise offline fallbacks work out of the box and are labeled honestly in the UI.

## Agent Session

<!-- Export via GET http://127.0.0.1:8787/api/openclaw/transcript, upload to https://dev.to/agent_sessions/new, click Make Public, and embed here -->

**Disclosures:**
- **Model provider:** Requesty (`https://router.requesty.ai/v1`) when `REQUESTY_API_KEY` is provided in `.env`; optional local Ollama/vLLM; deterministic offline fallback requires zero paid services.
- **Third-party code:** OpenClaw (`2026.12.17`), NVIDIA OpenShell (`0.1.13` CLI / `0.1.9` gateway), Next.js 15, React 19, Tailwind CSS v4, `lucide-react`, `ws`, TypeScript, Node.js built-ins, Python 3 stdlib.
- **Data & privacy:** 100% synthetic Workshop Wonders fixtures; no personal files, credentials, or real keys committed. Built collaboratively with Google Antigravity.
