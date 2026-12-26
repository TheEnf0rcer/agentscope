#!/usr/bin/env bash
# Smoke-check a running AgentScope server. Usage: scripts/smoke.sh [base-url]
# Operator API calls use AGENTSCOPE_OPERATOR_TOKEN, or the token file when it exists.
set -euo pipefail
BASE="${1:-http://127.0.0.1:8080}"
TOKEN="${AGENTSCOPE_OPERATOR_TOKEN:-}"
if [ -z "$TOKEN" ]; then
  for candidate in "${AGENTSCOPE_DATA_DIR:-./data}/operator.token" "./data/operator.token"; do
    if [ -f "$candidate" ]; then
      TOKEN="$(tr -d '[:space:]' < "$candidate")"
      break
    fi
  done
fi

health="$(curl -fsS "$BASE/api/v1/health")"
echo "health: $health"
python3 - "$BASE" "$TOKEN" <<'PY'
import json, sys, urllib.error, urllib.request

base = sys.argv[1].rstrip("/")
token = sys.argv[2]

def get(path, auth=True):
    req = urllib.request.Request(base + path, headers={"Accept": "application/json"})
    if auth and token:
        req.add_header("Authorization", "Bearer " + token)
    with urllib.request.urlopen(req, timeout=10) as resp:
        if resp.status != 200:
            raise SystemExit(f"{path}: HTTP {resp.status}")
        return json.loads(resp.read().decode())

# Check that the operator API is protected when sign-in is enabled.
auth_status = get("/api/v1/auth/status", auth=False)
if auth_status.get("auth_required"):
    try:
        get("/api/v1/dashboard", auth=False)
        raise SystemExit("dashboard was reachable without operator credentials")
    except urllib.error.HTTPError as exc:
        if exc.code != 401:
            raise
    if not token:
        raise SystemExit("operator sign-in is enabled but no token was found; set AGENTSCOPE_OPERATOR_TOKEN or read data/operator.token")
    print("operator auth: required, anonymous dashboard request gets HTTP 401")
else:
    print("operator auth: disabled")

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
audit = get("/api/v1/audit?limit=1")
print("audit entries:", audit["total"])
export_req = urllib.request.Request(base + "/api/v1/audit/export?format=csv", headers={"Accept": "text/csv"})
if token:
    export_req.add_header("Authorization", "Bearer " + token)
with urllib.request.urlopen(export_req, timeout=10) as resp:
    ctype = resp.headers.get("Content-Type", "")
    header = resp.readline().decode("utf-8", errors="replace").strip()
if not ctype.startswith("text/csv") or header != "id,timestamp,actor,action,target_type,target_id,summary,details":
    raise SystemExit(f"audit CSV export unexpected: content-type={ctype!r} header={header!r}")
print("audit CSV export: ok")
with urllib.request.urlopen(base + "/", timeout=10) as resp:
    body = resp.read().decode(errors="replace")
    if "AgentScope" not in body:
        raise SystemExit("static UI root did not contain AgentScope")
print("static UI: ok")
PY
