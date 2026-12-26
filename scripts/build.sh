#!/usr/bin/env bash
# Build the static UI, embed it, and compile both binaries.
set -euo pipefail
cd "$(dirname "$0")/.."

if [ ! -d web/node_modules ]; then
  (cd web && npm ci --no-audit --no-fund)
fi
(cd web && npm run typecheck && npm run build)
rm -rf internal/webui/dist
mkdir -p internal/webui/dist
cp -R web/out/. internal/webui/dist/
mkdir -p bin
CGO_ENABLED=0 go build -trimpath -o bin/agentscope ./cmd/agentscope
CGO_ENABLED=0 go build -trimpath -o bin/mock-mcp ./cmd/mock-mcp
echo "Built bin/agentscope and bin/mock-mcp with embedded UI."
