#!/usr/bin/env python3
"""
AETHERCLAW Policy & Flight-Recorder Offline Verifier (Python 3.11+ stdlib only)

Independently validates:
  1. openshell.policy.json zero-trust invariants (default-deny egress, ro mounts,
     ephemeral-only rw, broker-proxy secret isolation, <=60s lease TTL).
  2. Optional flight-recorder JSONL SHA-256 hash-chain integrity.

Usage:
  python3 scripts/verify_policy.py packages/policy/openshell.policy.json
  python3 scripts/verify_policy.py packages/policy/openshell.policy.json --ledger data/flight-recorder.jsonl
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

GENESIS_HASH = "0" * 64


def canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def verify_policy(policy_path: Path) -> list[str]:
    errors: list[str] = []
    data = json.loads(policy_path.read_text(encoding="utf-8"))

    if data.get("defaultAction") != "deny":
        errors.append("defaultAction must be 'deny'")
    if data.get("syscalls", {}).get("mode") != "allowlist":
        errors.append("syscalls.mode must be 'allowlist'")
    if data.get("filesystem", {}).get("defaultMode") != "read-only":
        errors.append("filesystem.defaultMode must be 'read-only'")

    for mount in data.get("filesystem", {}).get("mounts", []):
        if mount.get("mode") == "read-write":
            if mount.get("path") != "/tmp/scratch" and not mount.get("ephemeral"):
                errors.append(f"read-write mount {mount.get('path')} must be ephemeral /tmp/scratch")

    egress = data.get("egress", {})
    if egress.get("defaultAction") != "deny":
        errors.append("egress.defaultAction must be 'deny'")

    rule_ids: set[str] = set()
    for rule in egress.get("allowlist", []):
        rid = rule.get("id", "<missing>")
        if rid in rule_ids:
            errors.append(f"duplicate egress rule id: {rid}")
        rule_ids.add(rid)
        try:
            re.compile(rule.get("pathRegex", ""))
        except re.error as exc:
            errors.append(f"invalid pathRegex in rule {rid}: {exc}")

    secrets = data.get("secrets", {})
    if secrets.get("isolationMode") != "broker-proxy":
        errors.append("secrets.isolationMode must be 'broker-proxy'")
    if secrets.get("allowRawEnvInjection") is not False:
        errors.append("secrets.allowRawEnvInjection must be false")
    for alias in secrets.get("allowedAliases", []):
        if not str(alias.get("alias", "")).startswith("broker://"):
            errors.append(f"secret alias must use broker:// scheme: {alias.get('alias')}")

    ttl = data.get("approvals", {}).get("leaseTtlSeconds", 999)
    if not isinstance(ttl, int) or ttl < 5 or ttl > 60:
        errors.append(f"approvals.leaseTtlSeconds must be 5..60 (got {ttl})")

    for skill_id, spec in data.get("skills", {}).items():
        for eid in spec.get("egressIds", []):
            if eid not in rule_ids:
                errors.append(f"skill {skill_id} references unknown egressId {eid}")

    return errors


def verify_ledger(ledger_path: Path) -> tuple[int, list[str]]:
    errors: list[str] = []
    expected_prev = GENESIS_HASH
    expected_seq = 1
    count = 0

    raw_lines = [line for line in ledger_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    for line_no, line in enumerate(raw_lines, start=1):
        count += 1
        try:
            entry = json.loads(line)
        except json.JSONDecodeError as exc:
            errors.append(f"line {line_no}: invalid JSON ({exc})")
            continue

        seq = entry.get("seq")
        if seq != expected_seq:
            errors.append(f"line {line_no}: sequence gap (expected {expected_seq}, got {seq})")

        prev_hash = entry.get("prev_hash")
        if prev_hash != expected_prev:
            errors.append(f"line {line_no} (seq {seq}): prev_hash mismatch")

        recorded_hash = entry.get("current_hash")
        # TypeScript canonicalJson preserves explicit null values; match exact payload keys minus current_hash
        body_with_nulls = {k: v for k, v in entry.items() if k != "current_hash"}
        recomputed = hashlib.sha256(canonical_json(body_with_nulls).encode("utf-8")).hexdigest()
        if recomputed != recorded_hash:
            errors.append(f"line {line_no} (seq {seq}): current_hash mismatch (tampered payload)")

        expected_prev = str(recorded_hash)
        expected_seq = (seq + 1) if isinstance(seq, int) else expected_seq + 1

    return count, errors


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify OpenShell policy invariants and flight-recorder ledger.")
    parser.add_argument("policy", type=Path, help="Path to openshell.policy.json")
    parser.add_argument("--ledger", type=Path, default=None, help="Optional path to flight-recorder JSONL ledger")
    args = parser.parse_args()

    policy_errors = verify_policy(args.policy)
    if policy_errors:
        print(f"[FAIL] Policy validation failed for {args.policy}:", file=sys.stderr)
        for err in policy_errors:
            print(f"  - {err}", file=sys.stderr)
        return 1
    print(f"[OK] Policy invariants verified: {args.policy}")

    if args.ledger is not None:
        if not args.ledger.exists():
            print(f"[FAIL] Ledger not found: {args.ledger}", file=sys.stderr)
            return 1
        count, ledger_errors = verify_ledger(args.ledger)
        if ledger_errors:
            print(f"[FAIL] Ledger hash-chain verification failed ({count} entries):", file=sys.stderr)
            for err in ledger_errors:
                print(f"  - {err}", file=sys.stderr)
            return 1
        print(f"[OK] Flight-recorder hash chain verified: {count} entries in {args.ledger}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
