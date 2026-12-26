#!/usr/bin/env bash
# Smoke-check a running AgentScope server. Usage: scripts/smoke.sh [base-url]
set -euo pipefail
BASE="${1:-http://127.0.0.1:8080}"

health="$(curl -fsS "$BASE/api/v1/health")"
echo "health: $health"
python3 - "$BASE" <<'PY'
import json, sys, urllib.request

base = sys.argv[1].rstrip("/")

def get(path):
    with urllib.request.urlopen(base + path, timeout=10) as resp:
        if resp.status != 200:
            raise SystemExit(f"{path}: HTTP {resp.status}")
        return json.loads(resp.read().decode())

dash = get("/api/v1/dashboard")
metrics = dash["metrics"]
print("dashboard metrics:", {k: metrics[k] for k in ("connected_mcp_servers", "registered_tools", "tool_invocations", "blocked_operations", "pending_approvals")})
traffic = get("/api/v1/traffic?limit=1")
print("traffic total:", traffic["total"])
lab = get("/api/v1/lab")
run = lab.get("latest_run")
if run:
    print(f"lab latest: {run['passed']}/{run['total']} passed (pass_rate={run['pass_rate']})")
else:
    print("lab latest: none yet")
inv = get("/api/v1/inventory")
print("inventory servers:", len(inv["servers"]), "tools:", len(inv["tools"]))
findings = get("/api/v1/findings?limit=1")
print("findings total:", findings["total"])
with urllib.request.urlopen(base + "/", timeout=10) as resp:
    body = resp.read().decode(errors="replace")
    if "AgentScope" not in body:
        raise SystemExit("static UI root did not contain AgentScope")
print("static UI: ok")
PY
