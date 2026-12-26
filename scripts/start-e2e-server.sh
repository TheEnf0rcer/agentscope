#!/usr/bin/env bash
# Start a fresh seeded AgentScope server for Playwright E2E on loopback ports 3100/9191.
# Always wipes the dedicated .e2e-data directory; never touches ./data.
set -euo pipefail
cd "$(dirname "$0")/.."

if [ ! -x bin/agentscope ] || [ ! -x bin/mock-mcp ]; then
  echo "Missing binaries. Run: make build" >&2
  exit 1
fi
if [ ! -f internal/webui/dist/index.html ]; then
  echo "Missing embedded UI. Run: make web build-go" >&2
  exit 1
fi

rm -rf .e2e-data
mkdir -p .e2e-data
# The fixed operator token below is for this isolated E2E server only (.e2e-data, ports 3100/9191).
exec env \
  AGENTSCOPE_ADDR=127.0.0.1:3100 \
  AGENTSCOPE_OPERATOR_TOKEN=e2e-operator-token \
  AGENTSCOPE_LAB_ADDR=127.0.0.1:9191 \
  AGENTSCOPE_DATA_DIR="$PWD/.e2e-data" \
  AGENTSCOPE_ALLOWED_ORIGINS="http://127.0.0.1:3100,http://localhost:3100" \
  AGENTSCOPE_DEMO_SEED=true \
  AGENTSCOPE_DEMO_RUN_LAB=true \
  AGENTSCOPE_LOG_LEVEL=warn \
  ./bin/agentscope --config ./config/agentscope.dev.yaml
