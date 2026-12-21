---
title: "AETHERCLAW: Self-Healing OpenClaw Gateway & Live War-Room Secured by NVIDIA OpenShell"
published: false
description: "Autonomous dispatch & scam-defense gateway with default-deny OpenShell egress enforcement, dynamic schema-drift healing, Ed25519 two-key leases, and a cryptographic flight recorder."
tags: openclawchallenge, devchallenge, openshell, ai
---

*This is a submission for the **DEV OpenClaw Challenge: Round 2** — **A Clawmas Miracle** (or **Workshop Wonders**) + **North Pole Security Award (Best Implementation of NVIDIA OpenShell)**.*

## What I Built

**AETHERCLAW** is a hardened, OpenClaw-compatible autonomous gateway and live obsidian war-room that solves the #1 reason teams still hesitate to let AI agents touch real money, webhooks, and family inboxes: **prompt injection, credential exfiltration, and brittle mid-stream schema drift.**

Instead of asking an LLM to "please behave," AETHERCLAW wraps autonomous skills in **NVIDIA OpenShell-style zero-trust enforcement** (`packages/policy/openshell/policy.yaml` + real OS kernel Seatbelt / `openshell` CLI driver):

1. **Kills unauthorized egress before bytes leave the sandbox** (default-deny, host + method + path regex + binary-scoped `network_policies`, cloud metadata SSRF blocking, broker-proxy secret custody — verified live with a **0-packet / 0-byte TCP Sink Proof**).
2. **Defends against invoice-hijacking & senior-targeted scams** via a read-only, zero-egress **Scam Honeypot Deputy** that defangs attacker URLs, quotes forensic evidence, and displays clear human safety guidance.
3. **Self-heals unknown vendor schema drift dynamically** — paste *any* novel vendor JSON payload and the quarantined **Skill Forge** infers the field mappings, synthesizes a zero-egress parser, passes golden contract + adversarial injection tests, and seals a canonical SHA-256 `diffHash`.
4. **Gates high-risk hot-swaps behind 60-second Two-Key Approval Leases** (supporting detached **Ed25519** asymmetric Operator + Policy Authority key separation so the gateway cannot self-approve, with single-use nonces and live `DIFF_HASH_MISMATCH` rejection).
5. **Records everything in a tamper-evident Flight Recorder** — append-only SHA-256 hash-chained JSONL ledger (`prev_hash → current_hash`), independently verified by a zero-dependency Python verifier and exportable as deterministic `.json` / POSIX `.tar.gz` replay bundles.

**Bonus Sponsor Integration:** **Requesty** (`https://router.requesty.ai/v1`) is wired as the Tier-1 cloud router, with automatic fallback to OpenRouter → local Ollama/vLLM → deterministic zero-key mode so the live demo never fails offline or on rate limits.

## Demo Video (Insert 90-Second Recording Here)

> **Shot List for Your Recording (90s):**
> - **0:00–0:10:** Full War-Room hero frame showing live **Enforcement Topology SVG** + pulsing heartbeat + **OpenShell Backend badge** (`nvidia-openshell-cli`!).
> - **0:10–0:25:** Click **`10-Vector Blitz`** in the Judge Proof Lab → `10/10 BLOCKED`, `0 pkts / 0 bytes` at the real TCP sink.
> - **0:25–0:40:** Click **`2. Inject Poisoned Scam Payload`** → crimson spark killed in `<0.1ms` (`EXIT 137`) + Honeypot Deputy `100/100` + Senior-Safety Guidance.
> - **0:40–0:58:** Click **`Custom Drift JSON`** (paste/edit a weird JSON key live!) → Forge dynamically synthesizes `1.2.0-dynamic` and passes sandbox contract tests.
> - **0:58–1:18:** Click **`3. Request Two-Key Approval`** → **`Test Tampered Hash`** (`DIFF_HASH_MISMATCH`) → Sign Key 1 + Key 2 → **`Approve & Hot-Swap`** (emerald `parser@1.2.0-dynamic`, 0 dropped heartbeats).
> - **1:18–1:30:** Click **`Simulate Tamper`** (shows real `CURRENT_HASH_MISMATCH` caught on scratch copy) → **`Verify Chain`** → run `openshell policy lint packages/policy/openshell/policy.yaml` in terminal!

## How I Used NVIDIA OpenShell

- Native `version: 1` policy manifest: [`packages/policy/openshell/policy.yaml`](./packages/policy/openshell/policy.yaml) (`landlock: hard_requirement`, read-only system mounts, binary-scoped REST `network_policies` for Requesty and NorthStar Workshop endpoints).
- Dynamic compiler (`compileToOpenShellYaml`) in `packages/policy/src/openshell-yaml.ts`.
- Real runtime adapter (`packages/gateway/src/openshell-driver.ts`) detecting `openshell --version` / `openshell status` with transparent fallback to macOS `/usr/bin/sandbox-exec` Seatbelt kernel isolation.
- OpenClaw plugin package: `openclaw/SKILL.md`, `openclaw/openclaw.plugin.json`, `openclaw/openclaw.example.json`.

> **REMINDER BEFORE SUBMITTING:** Complete the official **NVIDIA OpenShell Feedback Survey** linked on the DEV Round 2 challenge post to remain eligible for the **NVIDIA DGX Spark** prize!

## Repository & Quickstart

```bash
pnpm install
pnpm test
pnpm verify:policy
pnpm dev
```

Open **http://127.0.0.1:3000** (works out of the box with zero paid API keys). Optional live Requesty routing: set `REQUESTY_API_KEY` in `.env`.
