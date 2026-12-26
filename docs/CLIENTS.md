# Connecting MCP Clients to AgentScope

AgentScope is an MCP proxy. An MCP client connects to AgentScope. AgentScope checks policy, asks for human approval when needed, records redacted traffic, and forwards allowed calls to the configured upstream server.

Each entry in `servers` in `config/agentscope.yaml` has one endpoint:

```text
http://127.0.0.1:8080/mcp/<server-id>
```

With the default config and demo data, use:

| Server id | Upstream | Endpoint |
| --- | --- | --- |
| `mock-mcp-http` | Synthetic workspace over Streamable HTTP | `http://127.0.0.1:8080/mcp/mock-mcp-http` |
| `mock-mcp-stdio` | Synthetic workspace over stdio (`./bin/mock-mcp`) | `http://127.0.0.1:8080/mcp/mock-mcp-stdio` |

Start AgentScope first, from the repository root:

```bash
make build
make run
```

The rest of this guide assumes the default address `http://127.0.0.1:8080`. If you changed `server.addr` or `AGENTSCOPE_ADDR`, change the port in the URLs below.

> The dashboard needs operator sign-in. Agent endpoints need an agent credential in `required` mode (the built-in default and the setting in `config/agentscope.yaml`). The separate demo config `config/agentscope.dev.yaml` uses explicit `development` mode so self-declared headers work for local trials. Keep the default loopback bind, and do not expose the port to an untrusted network. See [SECURITY.md](SECURITY.md) and [IDENTITY.md](IDENTITY.md).

## Client overview

| Client | How it connects | Where the config lives | Example file |
| --- | --- | --- | --- |
| Claude Desktop | stdio only; starts `npx -y mcp-remote <url>` as a bridge | `claude_desktop_config.json` | [examples/clients/claude-desktop-config.json](../examples/clients/claude-desktop-config.json) |
| Cursor | Streamable HTTP (`url`) | `.cursor/mcp.json` (project) or `~/.cursor/mcp.json` (global) | [examples/clients/cursor-mcp.json](../examples/clients/cursor-mcp.json) |
| VS Code | Streamable HTTP (`type: "http"`, `url`) in the portable `mcpServers` format | `.mcp.json` (workspace) or `~/.copilot/mcp-config.json` (personal) | [examples/clients/vscode-mcp.json](../examples/clients/vscode-mcp.json) |
| Codex | Streamable HTTP (`url`) | `~/.codex/config.toml` or `.codex/config.toml` in a trusted project | [examples/clients/codex-config.toml](../examples/clients/codex-config.toml) |

All examples point at the demo endpoint `http://127.0.0.1:8080/mcp/mock-mcp-http`. Replace the server id with the id of the server you want to test.

### Agent credential (required mode) and the demo default

In `required` mode AgentScope authenticates every `/mcp/*` call with `Authorization: Bearer <agent-credential>`. The credential selects the registered agent and its server-side role; `X-AgentScope-Agent` and `X-AgentScope-Role` are ignored.

1. Sign in to AgentScope as the operator. On the **Agents** page, register the agent with a policy role (for example `analyst`) and issue a credential. Copy it when it is shown; it cannot be read again.
2. Add the header `Authorization: Bearer <agent-credential>` in your MCP client config. Keep the credential out of files you commit; prefer an environment variable where the client supports it, or a local untracked config file with restricted permissions.
3. For HTTP tool calls, send the same header to `/api/v1/http-tools/<tool>/invoke`.

| Client | Where to put the header |
| --- | --- |
| Claude Desktop (through `mcp-remote`) | Add `"--header", "Authorization: Bearer <credential>"` to the `args` list after the URL. |
| Cursor | `"headers": {"Authorization": "Bearer <credential>"}` in the server entry. |
| VS Code | `"headers": {"Authorization": "Bearer <credential>"}` in the server entry (both `mcpServers` and `servers` formats). |
| Codex | `http_headers = { Authorization = "Bearer <credential>" }` in the `[mcp_servers.<name>]` table. |
| Custom MCP client | Send `Authorization: Bearer <credential>` on every HTTP request to `/mcp/<server-id>`. |

The credential is not sent upstream: AgentScope strips incoming `Authorization`, cookie, `x-agentscope-*`, origin, referer, and `sec-*` headers before contacting an upstream MCP or HTTP server. Keep upstream secrets in server `headers` / `headers_from_env` configuration.

Error responses in `required` mode: missing or unknown credential -> HTTP 401 with `WWW-Authenticate: Bearer realm="agentscope-agent"` and error code `agent_unauthorized` (MCP clients see the HTTP error; no JSON-RPC forwarding); disabled agent -> 403 `agent_disabled`; expired agent -> 403 `agent_expired`; request quota exceeded -> 429 `agent_quota_exceeded`; session budget exceeded -> 429 `agent_session_budget_exceeded`. 429 responses include `Retry-After`.

The normal `config/agentscope.yaml` sets `agents.auth_mode: required`, so clients must send a registered agent credential. For local demos without credentials, start AgentScope with `config/agentscope.dev.yaml`, which sets `agents.auth_mode: development`. In that explicit mode, AgentScope reads the role from `X-AgentScope-Role` (default `analyst`) and the agent id from `X-AgentScope-Agent` (default `anonymous-agent`), and no credential is needed. The startup log warns that development mode is active. Set `agents.auth_mode: required` or `AGENTSCOPE_AGENT_AUTH_MODE=required` for real use.

The demo policy lets `analyst` call `email.*`, `tickets.*`, `docs.*`, `memory.*`, `crm.lookup_customer`, and `infra.read_status`. `email.send_email` and `infra.restart_service` need approval. `crm.export_customers`, `infra.delete_service`, and `system.*` are denied. In development mode only, clients with a `headers` map (Cursor, VS Code) or `http_headers` (Codex) can set `"X-AgentScope-Agent": "cursor"`; never put secrets in config files that you commit.

## Claude Desktop

Claude Desktop reads `claude_desktop_config.json` and starts local stdio servers with `command` and `args`. The file does not accept a remote `url` entry. To connect Claude Desktop to AgentScope, use the `mcp-remote` bridge. `mcp-remote` runs as a local stdio server and forwards MCP messages to the AgentScope URL. Node.js must be installed.

Config file locations:

- macOS: `~/Library/Application Support/Claude/claude_desktop_config.json`
- Windows: `%APPDATA%\Claude\claude_desktop_config.json`
- Linux: `~/.config/Claude/claude_desktop_config.json`

You can also open it from Claude Desktop: **Settings > Developer > Edit Config**.

Add this entry to `mcpServers`, or copy [examples/clients/claude-desktop-config.json](../examples/clients/claude-desktop-config.json):

```json
{
  "mcpServers": {
    "agentscope-demo": {
      "command": "npx",
      "args": [
        "-y",
        "mcp-remote",
        "http://127.0.0.1:8080/mcp/mock-mcp-http"
      ]
    }
  }
}
```

Quit Claude Desktop completely and start it again after you save the file. Then check that the server and its tools show up in the tools menu.

Notes:

- To use a wrapped local server, replace the URL with `http://127.0.0.1:8080/mcp/<id>`, for example `http://127.0.0.1:8080/mcp/mock-wrapped`.
- Anthropic's custom connector flow connects from Anthropic's cloud and cannot reach `127.0.0.1` on your machine. Use `mcp-remote` for a local AgentScope instance.
- If you already have other servers in `mcpServers`, keep them and add the new entry.

## Cursor

Cursor reads MCP servers from `.cursor/mcp.json` in the project root (shared with the team) or `~/.cursor/mcp.json` in your home folder (all projects). A remote server entry needs only `url`. Cursor supports Streamable HTTP for remote servers.

Copy [examples/clients/cursor-mcp.json](../examples/clients/cursor-mcp.json) into one of those files, or merge this into the existing `mcpServers` object:

```json
{
  "mcpServers": {
    "agentscope-demo": {
      "url": "http://127.0.0.1:8080/mcp/mock-mcp-http"
    }
  }
}
```

Optional: add `"headers": {"X-AgentScope-Agent": "cursor"}` to the entry to label traffic from Cursor.

After you save the file, restart Cursor or reload the MCP servers from the MCP settings page. The server's tools then appear in the tools list.

## VS Code

Current VS Code releases use the portable `mcpServers` format for Copilot agent sessions:

- `.mcp.json` at the workspace root: shared with the team.
- `~/.copilot/mcp-config.json` (or `$COPILOT_HOME/mcp-config.json`): personal, all workspaces.

Copy [examples/clients/vscode-mcp.json](../examples/clients/vscode-mcp.json) into the file, or merge this into the existing `mcpServers` object:

```json
{
  "mcpServers": {
    "agentscope-demo": {
      "type": "http",
      "url": "http://127.0.0.1:8080/mcp/mock-mcp-http"
    }
  }
}
```

Older VS Code versions, and the deprecated Local harness, read `.vscode/mcp.json` (workspace) or the profile `mcp.json`. Those files use a top-level `servers` key instead of `mcpServers`. The entry fields are the same:

```json
{
  "servers": {
    "agentscope-demo": {
      "type": "http",
      "url": "http://127.0.0.1:8080/mcp/mock-mcp-http"
    }
  }
}
```

Reload the VS Code window after you edit the file. Optional: add `"headers": {"X-AgentScope-Agent": "vscode"}` to the entry.

## Codex

Codex reads MCP servers from `~/.codex/config.toml` (all projects) or `.codex/config.toml` in a trusted project. Add a `[mcp_servers.<name>]` table with `url`, or run the CLI command:

```bash
codex mcp add agentscope-demo --url http://127.0.0.1:8080/mcp/mock-mcp-http
```

Or add [examples/clients/codex-config.toml](../examples/clients/codex-config.toml) to `~/.codex/config.toml`:

```toml
[mcp_servers.agentscope-demo]
url = "http://127.0.0.1:8080/mcp/mock-mcp-http"
```

Check the result with `codex mcp list`, or use `/mcp` inside the Codex TUI. Optional: add `http_headers = { "X-AgentScope-Agent" = "codex" }` to the table.

## Wrapped local stdio servers

`agentscope wrap` starts AgentScope and adds one local stdio MCP server from the command line. You do not need to edit `config/agentscope.yaml` to try a stdio server. The wrapped server still gets policy checks, approvals, redacted capture, the dashboard, and the validation lab.

Syntax, from the repository root:

```bash
./bin/agentscope wrap [--config path] [--id id] [--name name] -- <command> [args...]
```

Example with the bundled mock stdio server:

```bash
./bin/agentscope wrap --id mock-wrapped -- ./bin/mock-mcp
```

The startup log shows the endpoint (`mcp_url`). Connect a client to `http://127.0.0.1:8080/mcp/mock-wrapped`:

- Cursor, VS Code, Codex: put that URL in the client config as shown above.
- Claude Desktop: use `npx -y mcp-remote http://127.0.0.1:8080/mcp/mock-wrapped`.

Another example, a local filesystem MCP server started with `npx`:

```bash
./bin/agentscope wrap --id filesystem -- npx -y @modelcontextprotocol/server-filesystem /path/to/project
```

Options:

- `--config path`: AgentScope config file. Default: `AGENTSCOPE_CONFIG`, then `config/agentscope.yaml`. Relative paths in the config (policy, database, commands) use the current directory, so run from the repository root.
- `--id id`: server id and URL path. Default: derived from the command name (`./bin/mock-mcp` becomes `mock-mcp`). The id must be 2 to 40 characters: lowercase letters, digits, `_`, or `-`. It must not already exist in the config. Pass `--id` when the derived name is not valid or not the one you want.
- `--name name`: display name in the UI and API. Default: `Wrapped <command name>`.
- Everything after `--` is the command and its arguments. The command inherits AgentScope's environment. Set API keys for the child server in your shell, not in config files.

The wrapper uses the normal server process: the dashboard stays at `http://127.0.0.1:8080/`, the address and storage come from the config and environment variables (`AGENTSCOPE_ADDR`, `AGENTSCOPE_DATA_DIR`, `AGENTSCOPE_POLICY_PATH`, ...), and demo data is seeded only when `demo.seed` is true (set `AGENTSCOPE_DEMO_SEED=false` to skip it). If the child process exits, AgentScope starts it again on the next call. `wrap` exposes the stdio child as an HTTP upstream; clients still connect over HTTP and need the agent credential header in `required` mode. AgentScope does not give the child process AgentScope credentials or caller headers.

Policy: the default policy allows only the synthetic demo tools. Tool calls to a new server are denied with JSON-RPC error `-32010` and reason `tool_not_allowlisted` until you add the new tool names to `config/policy.yaml`. For example, for a filesystem server, add `read_file` and other allowed tools to `tools.allow`, to the role's `allow` list, and to `tool_rules` when you want risk, read-only, or approval settings. To watch traffic first, use a copy of the policy with `mode: observe` and point `AGENTSCOPE_POLICY_PATH` at it. See [POLICY.md](POLICY.md) for all rule types.

## Add servers to config/agentscope.yaml

To keep servers between restarts, add them to `servers` in `config/agentscope.yaml` and restart AgentScope. Each server then has its own endpoint: `http://127.0.0.1:8080/mcp/<id>`.

```yaml
servers:
  - id: my-http
    name: "My remote MCP server"
    description: "Hosted MCP server used by the team."
    transport: streamable_http
    url: "https://mcp.example.com/mcp"
    timeout: 30s
    headers_from_env:
      Authorization: MY_MCP_TOKEN
  - id: my-stdio
    name: "My local MCP server"
    description: "Local stdio MCP server on this machine."
    transport: stdio
    command: ["npx", "-y", "@modelcontextprotocol/server-everything"]
    timeout: 30s
```

Notes:

- `id` must match `[a-z0-9][a-z0-9_-]{1,39}` and must be unique. The id is the last part of the MCP URL.
- `transport` is `streamable_http` or `stdio`.
- HTTP credentials belong in environment variables, referenced with `headers_from_env` (header name to environment variable name). Do not write tokens in the YAML. `headers` exists for non-secret static headers.
- `stdio` commands run with AgentScope's environment plus optional `env` entries. `work_dir` sets the child working directory. Use an absolute path for commands outside the repository root, or put the wrapper binary on `PATH`.
- Memory integrations and tool annotations are optional. See the existing mock entries and [ARCHITECTURE.md](ARCHITECTURE.md).

## Troubleshooting

- **The client shows no tools.** Check that AgentScope is running (`curl http://127.0.0.1:8080/api/v1/health`) and that the URL path uses a configured server id. A wrong id returns HTTP 404.
- **Tool call fails with `-32010`.** Policy denied the call. Check `tools.allow`, the role allow list (default `analyst`), `tool_rules`, and destinations in `config/policy.yaml`. Reload the policy from the dashboard or with `POST /api/v1/policy/reload`.
- **Tool call fails with HTTP 401 `agent_unauthorized`.** You are in `required` mode and did not send a valid `Authorization: Bearer asa_...` credential, or the client did not forward the header. For a local demo without credentials, start with `config/agentscope.dev.yaml` (`development` mode). In `required` mode, check the credential prefix on the Agents page and rotate or reissue if needed.
- **HTTP 403 `agent_disabled` or `agent_expired`, or HTTP 429.** Enable the agent or extend its expiry on the Agents page. 429 means the agent's optional 60-second request quota or session budget is used up; wait for `Retry-After` or raise the limit.
- **Tool call fails with `-32011` or `-32012`.** Approval was rejected or timed out. Approve pending calls on the dashboard within `approval.timeout_seconds` (default 60 seconds).
- **Claude Desktop does not show the server.** Make sure the entry uses `command` and `args` only, that Node.js is installed (`npx --version`), and that Claude Desktop was fully restarted.
- **VS Code does not read the file.** Use the right file and key: `.mcp.json` with `mcpServers` for current Copilot sessions, or `.vscode/mcp.json` with `servers` for older versions.
- **Wrapped server fails to start.** Run the command by hand in a terminal to check that it works outside AgentScope. AgentScope discards child stderr, so check the command path and the startup log.
