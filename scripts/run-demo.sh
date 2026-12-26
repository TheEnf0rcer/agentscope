#!/usr/bin/env bash
# Build if needed and run AgentScope locally with seeded demo data.
set -euo pipefail
cd "$(dirname "$0")/.."
if [ ! -x bin/agentscope ] || [ ! -x bin/mock-mcp ]; then
  bash scripts/build.sh
fi
if [ ! -d internal/webui/dist ]; then
  echo "UI dist is missing. Run: bash scripts/build.sh" >&2
  exit 1
fi
exec env \
  AGENTSCOPE_ADDR="${AGENTSCOPE_ADDR:-127.0.0.1:8080}" \
  AGENTSCOPE_LAB_ADDR="${AGENTSCOPE_LAB_ADDR:-127.0.0.1:9090}" \
  AGENTSCOPE_DEMO_SEED="${AGENTSCOPE_DEMO_SEED:-true}" \
  AGENTSCOPE_DEMO_RUN_LAB="${AGENTSCOPE_DEMO_RUN_LAB:-true}" \
  ./bin/agentscope --config ./config/agentscope.dev.yaml "$@"
