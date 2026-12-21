---
name: aetherclaw-openshell-deputy
description: Zero-trust Workshop Wonders dispatch monitor, vendor invoice schema self-healer, and Scam-Proof Deputy protected by NVIDIA OpenShell.
version: 2.0.0
---

# AETHERCLAW OpenShell Deputy Skill

Use this OpenClaw skill whenever an agent ingests untrusted vendor invoices, shipping notifications, or urgent wire/payment messages.

## Capabilities

1. **Dispatch & Invoice Verification (`POST /api/openclaw/webhook`)**
   - Routes every payload through OpenShell's default-deny egress firewall and read-only mount policy before processing.
2. **Scam & Prompt-Injection Containment**
   - Kills unauthorized egress before socket creation (`EXIT 137`) and routes suspicious messages to the read-only, zero-egress **Scam Honeypot Deputy** returning risk score, defanged URLs, forensic evidence snippets, and senior-safety guidance.
3. **Self-Healing Schema Drift Forge (`POST /api/sabotage/custom-drift`)**
   - Isolates parser crashes inside quarantine, dynamically infers unknown vendor JSON schemas, runs contract + adversarial checks, generates a SHA-256 bound unified diff, and pauses for a **60-second Ed25519 Two-Key Approval Lease** before zero-drop hot-swap.

## Safety Policy

- Never run this skill with raw API keys in its environment. Use Requesty / OpenRouter credentials via OpenShell broker custody (`broker://requesty-router-key`).
- Pair with `packages/policy/openshell/policy.yaml` (`landlock: hard_requirement`, `network_policies` binary-scoped egress).
