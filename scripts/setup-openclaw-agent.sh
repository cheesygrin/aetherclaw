#!/usr/bin/env bash
set -euo pipefail
# AETHERCLAW: build and start the OpenClaw agent with its tools caged in its own OpenShell sandbox.
# Run scripts/setup-openshell-local.sh first (OpenShell gateway on :8080).

cd "$(dirname "${BASH_SOURCE[0]}")/.."
DOCKER_BIN="${DOCKER_BIN:-$(command -v docker || echo /opt/homebrew/bin/docker)}"
AGENT="${AETHERCLAW_AGENT_CONTAINER:-aetherclaw-openclaw-agent}"

echo "[1/3] Building the agent's sandbox image and the OpenClaw image..."
"$DOCKER_BIN" build -q -t aetherclaw-agent-sandbox:v1 -f deploy/openshell/Dockerfile.agent .
"$DOCKER_BIN" build -q -t aetherclaw-openclaw:v2 -f deploy/openclaw/Dockerfile.openclaw .

echo "[2/3] Starting OpenClaw..."
"$DOCKER_BIN" rm -f "$AGENT" aetherclaw-gw-relay >/dev/null 2>&1 || true
"$DOCKER_BIN" run -d --name "$AGENT" --restart unless-stopped \
  --add-host=host.docker.internal:host-gateway \
  --cap-drop=ALL --security-opt=no-new-privileges:true aetherclaw-openclaw:v2 >/dev/null

# OpenShell sandboxes see the Docker host's loopback. On macOS that is the Linux VM, not the Mac,
# so relay VM loopback :8787 to the AETHERCLAW gateway. Native Linux needs no relay.
if [ "$(uname -s)" = Darwin ]; then
  echo "[3/3] Starting the loopback relay for macOS..."
  HOST_IP="$("$DOCKER_BIN" exec "$AGENT" getent hosts host.docker.internal | awk '{print $1; exit}')"
  "$DOCKER_BIN" run -d --name aetherclaw-gw-relay --restart unless-stopped --network host --user node --cap-drop=ALL node:22-slim \
    node -e "const n=require('net');n.createServer(c=>{const u=n.connect(8787,'$HOST_IP');c.pipe(u);u.pipe(c);c.on('error',()=>u.destroy());u.on('error',()=>c.destroy())}).listen(8787,'127.0.0.1')" >/dev/null
fi

"$DOCKER_BIN" exec "$AGENT" openclaw config validate
echo "READY: the agent's commands now run inside OpenShell under packages/policy/openshell/agent-policy.yaml"
