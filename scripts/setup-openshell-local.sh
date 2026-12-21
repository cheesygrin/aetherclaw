#!/usr/bin/env bash
set -euo pipefail

# AETHERCLAW — Reproducible Local NVIDIA OpenShell Gateway & Sandbox Setup
# Requires: Docker (Docker Desktop, Docker Engine, or Colima) + `openshell` CLI

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OPENSHELL_BIN="${OPENSHELL_BIN:-$(command -v openshell || echo /opt/homebrew/bin/openshell)}"
DOCKER_BIN="${DOCKER_BIN:-$(command -v docker || echo /opt/homebrew/bin/docker)}"
SANDBOX_NAME="${AETHERCLAW_SANDBOX_NAME:-aetherclaw-sbx}"
POLICY_PATH="$REPO_ROOT/packages/policy/openshell/policy.yaml"

echo "[1/5] Linting OpenShell policy.yaml..."
"$OPENSHELL_BIN" policy lint "$POLICY_PATH"

echo "[2/5] Starting NVIDIA OpenShell gateway container (127.0.0.1:8080)..."
"$DOCKER_BIN" rm -f aetherclaw-openshell-gw >/dev/null 2>&1 || true
"$DOCKER_BIN" run --rm --user 0 \
  -v /var/lib/openshell:/var/lib/openshell \
  -e HOME=/var/lib/openshell \
  ghcr.io/nvidia/openshell/gateway:latest \
  generate-certs --output-dir /var/lib/openshell/tls

"$DOCKER_BIN" run -d --name aetherclaw-openshell-gw --restart unless-stopped --user 0 \
  -p 127.0.0.1:8080:8080 \
  -p 127.0.0.1:8081:8081 \
  -v /var/run/docker.sock:/var/run/docker.sock \
  -v /var/lib/openshell:/var/lib/openshell \
  -v "$REPO_ROOT/deploy/openshell/gateway.toml:/etc/openshell/gateway.toml:ro" \
  -e OPENSHELL_GATEWAY_CONFIG=/etc/openshell/gateway.toml \
  -e "OPENSHELL_DB_URL=sqlite:/var/lib/openshell/gateway.db?mode=rwc" \
  -e XDG_DATA_HOME=/var/lib/openshell \
  -e HOME=/var/lib/openshell \
  --entrypoint /usr/local/bin/openshell-gateway \
  ghcr.io/nvidia/openshell/gateway:latest

for _ in $(seq 1 30); do
  if curl -sf http://127.0.0.1:8081/healthz >/dev/null 2>&1; then break; fi
  sleep 2
done

echo "[3/5] Registering local gateway with openshell CLI..."
"$OPENSHELL_BIN" gateway add http://127.0.0.1:8080 --name openshell-docker --local >/dev/null 2>&1 || true
"$OPENSHELL_BIN" gateway select openshell-docker >/dev/null 2>&1 || true
"$OPENSHELL_BIN" status

echo "[4/5] Building aetherclaw-sandbox:v1 image..."
"$DOCKER_BIN" build -t aetherclaw-sandbox:v1 -f "$REPO_ROOT/deploy/openshell/Dockerfile.sandbox" "$REPO_ROOT"

echo "[5/5] Creating persistent OpenShell sandbox '$SANDBOX_NAME'..."
"$OPENSHELL_BIN" sandbox delete "$SANDBOX_NAME" >/dev/null 2>&1 || true
sleep 2
nohup "$OPENSHELL_BIN" sandbox create \
  --name "$SANDBOX_NAME" \
  --from aetherclaw-sandbox:v1 \
  --policy "$POLICY_PATH" \
  --no-tty \
  -- /bin/sh -c "sleep 86400" >/tmp/openshell-sbx-keeper.log 2>&1 &

for _ in $(seq 1 20); do
  if "$OPENSHELL_BIN" sandbox list 2>/dev/null | grep -q "${SANDBOX_NAME}.*Ready"; then
    echo "READY: OpenShell sandbox '$SANDBOX_NAME' is active."
    "$OPENSHELL_BIN" sandbox list
    exit 0
  fi
  sleep 1
done

echo "ERROR: Sandbox did not reach Ready phase; check /tmp/openshell-sbx-keeper.log" >&2
exit 1
