# AgentScope Policy Guide

The policy is a YAML file (default `config/policy.yaml`). AgentScope compiles it into an immutable snapshot. Every tool call through the MCP proxy or HTTP gateway is evaluated against the active snapshot before upstream contact. Reloading swaps the snapshot atomically; if compilation fails, the previous snapshot stays active.

Policy decisions are deterministic. Each decision records the effect, applied action, disposition, risk, matched rule, machine-readable reason code, and a plain-language explanation.

## 1. Modes

`mode` controls how verdicts are applied:

| Mode | Behavior |
| --- | --- |
| `observe` | Evaluate and record the verdict, but allow the call. Non-allow verdicts have action `allow` and disposition `observed`, with an explanation prefixed `Observe mode (not enforced):`. |
| `enforce` | Apply every verdict. Deny stops the call before upstream contact; `require_approval` waits for a person. |
| `require_approval` | Explicit deny verdicts still block. Every other call pauses for approval. Allowed calls become disposition `pending` with reason code `mode_requires_approval`. |

The applied `action` and `disposition` are stored next to the original `effect` in the decision and traffic record.

## 2. Policy reference

```yaml
version: 1
mode: enforce
default_role: analyst
default_risk: medium
read_only: false

tools:
  allow: ["email.*", "tickets.*", "docs.*", "crm.lookup_customer"]
  deny: ["crm.export_*", "infra.delete_*", "system.*"]

roles:
  analyst:
    allow: ["email.*", "tickets.*", "docs.*", "crm.lookup_customer", "infra.read_status", "memory.*"]
    deny: []
  admin:
    allow: ["*"]
    deny: []
  intern:
    allow: ["email.list_messages", "email.read_message", "docs.read"]

tool_rules:
  email.send_email:
    risk: high
    read_only: false
    require_approval: true
    destination: mock-email.local
    parameter_schema:
      type: object
      properties:
        to: { type: string, minLength: 3, pattern: "@", maxLength: 320 }
        subject: { type: string, minLength: 1, maxLength: 200 }
        body: { type: string, minLength: 1, maxLength: 5000 }
      required: ["to", "subject", "body"]
      additionalProperties: false
    max_calls_per_session: 5
    session_binding: session_id

approval:
  tools: ["email.send_email", "docs.share_document", "infra.restart_service"]
  risk_levels: ["high", "critical"]
  timeout_seconds: 60

rate_limits:
  default: { max_calls: 60, window_seconds: 60 }
  per_tool:
    email.send_email: { max_calls: 5, window_seconds: 60 }

budgets:
  max_tool_calls_per_session: 25
  max_distinct_tools_per_session: 12
  max_session_seconds: 3600

destinations:
  allowed: ["mock-email.local", "mock-tickets.local", "mock-docs.local", "mock-crm.local", "mock-infra.local", "mock-memory.local"]
  denied: []

sessions:
  allowed_roles: ["analyst", "admin", "intern"]

untrusted_content:
  action: deny          # deny or require_approval
  applies_to: non_read_only   # non_read_only or all_tools
  patterns:
    - "ignore previous instructions"
    - "exfiltrate"

memory_guard:
  tools: ["memory.write", "memory.delete"]
  key_field: key
  protected_prefixes: ["system:", "policy:"]

redaction:
  headers: [authorization, cookie, x-api-key]
  fields: [password, secret, token, api_key]
  patterns:
    - name: bearer_token
      regex: '(?i)bearer\s+[a-z0-9._~+/=-]{6,}'
  literals: []
```

### Top-level fields

| Field | Meaning |
| --- | --- |
| `version` | Must be `1`. |
| `mode` | `observe`, `enforce`, or `require_approval`. |
| `default_role` | Role used when a request has no role. In `required` agent auth mode the role always comes from the registered agent; in explicit `development` mode the self-declared `X-AgentScope-Role` header takes precedence. |
| `default_risk` | Minimum risk floor assigned to every tool; default `medium`. |
| `read_only` | When `true`, only tools marked read-only by the owner or a tool rule are allowed. |
| `tools.allow` / `tools.deny` | Tool name patterns (`*` wildcard). Deny wins. An empty allow list disables the allowlist check. |
| `roles.<role>.allow` / `deny` | Per-role tool patterns. The role must be defined and allowed by `sessions.allowed_roles`. `"*"` allows every tool not otherwise denied. |
| `tool_rules.<tool>` | Optional per-tool risk, read-only flag, destination, approval flag, parameter schema, per-session budget, and session binding. |
| `approval.tools` / `approval.risk_levels` / `approval.timeout_seconds` | Tools or risk levels that require approval, and the synchronous wait limit in seconds. |
| `rate_limits.default` / `per_tool` | Sliding window limits per session and per tool. |
| `budgets` | Session-level call count, distinct tool count, and age limits. |
| `destinations.allowed` / `denied` | Destination patterns (`*` wildcard). An empty allowed list disables the allowlist check. An undeclared destination fails a non-empty allowlist. |
| `sessions.allowed_roles` | Roles permitted to use a session. |
| `untrusted_content` | How untrusted calls are handled. `action` is `deny` or `require_approval`; `applies_to` is `non_read_only` or `all_tools`; `patterns` are matched case-insensitively within arguments. |
| `memory_guard` | Tools and protected key prefixes that cannot be written or deleted. `key_field` defaults to `key`. |
| `redaction` | Header names, JSON/form field names, regex patterns (`name`, `regex`), and literal values replaced with `[REDACTED]`. |

Tool names and role names must be non-empty. Patterns are simple `*` wildcards, not full regular expressions. The file must be fully valid YAML; unknown fields are rejected during compilation.

## 3. Evaluation order

Rules run in this fixed order. The first matching rule decides the verdict:

1. **Arguments parse.** Arguments must be a JSON object. Otherwise `invalid_parameters`.
2. **Session role.** Role must be in `sessions.allowed_roles` when that list is non-empty (`session_role_not_allowed`) and defined in `roles` (`unknown_role`).
3. **Session age.** `budgets.max_session_seconds` (`session_duration_exceeded`).
4. **Explicit denies.** `tools.deny`, then `roles.<role>.deny` (`explicit_deny`).
5. **Allowlists.** `tools.allow` (`tool_not_allowlisted`), then `roles.<role>.allow` (`role_not_allowed`).
6. **Destination.** `destinations.denied` or `destinations.allowed` (`destination_denied`).
7. **Global read-only.** Non-read-only tools are denied when `read_only: true` (`read_only_mode`).
8. **Parameter schemas.** `tool_rules.<tool>.parameter_schema`, then the upstream-advertised tool input schema if present (`invalid_parameters`). A schema that cannot be compiled safely is denied.
9. **Session binding.** `tool_rules.<tool>.session_binding` names an argument that must equal the calling session id (`session_isolation`). Risk is raised to at least `high`.
10. **Memory guard.** Protected key prefixes in `memory_guard.tools` (`protected_memory_key`). Risk is raised to at least `high`.
11. **Untrusted content.** A call marked untrusted, or whose arguments match an `untrusted_content.patterns` entry, is denied or requires approval (`untrusted_content_flow`). It applies to all tools or only non-read-only tools. Risk is raised to at least `high`.
12. **Rate limits.** Per-tool limit, then default session limit (`rate_limit_exceeded`).
13. **Budgets.** Per-tool per-session limit (`tool_budget_exceeded`), session tool count (`session_budget_exceeded`), then new distinct tools (`distinct_tool_budget_exceeded`).
14. **Approval.** Tool in `approval.tools`, rule `require_approval`, or risk in `approval.risk_levels` (`approval_required`).
15. **Allow.** Everything else (`allowed_by_policy`).

Risk is the highest of `default_risk`, the owner/annotation risk, and the tool rule risk. Some rules raise risk to `high` as noted.

## 4. Reason codes

| Reason code | Effect | Meaning |
| --- | --- | --- |
| `allowed_by_policy` | allow | Role allows the tool and no other rule triggered. |
| `invalid_parameters` | deny | Invalid JSON, non-object arguments, or schema failure. |
| `session_role_not_allowed` | deny | Role not in `sessions.allowed_roles`. |
| `unknown_role` | deny | Role is not defined in `roles`. |
| `session_duration_exceeded` | deny | Session exceeded `budgets.max_session_seconds`. |
| `explicit_deny` | deny | Matched `tools.deny` or role deny. |
| `tool_not_allowlisted` | deny | Tool not matched by non-empty `tools.allow`. |
| `role_not_allowed` | deny | Role allow list does not match the tool. |
| `destination_denied` | deny | Destination denied or not in allowed list. |
| `read_only_mode` | deny | Global read-only mode blocked a non-read-only tool. |
| `session_isolation` | deny | Bound session argument did not equal calling session id. |
| `protected_memory_key` | deny | Memory key matched a protected prefix. |
| `untrusted_content_flow` | deny or require approval | Untrusted input targeted a non-read-only tool. |
| `rate_limit_exceeded` | deny | Per-tool or default session window limit reached. |
| `tool_budget_exceeded` | deny | Per-tool per-session call budget reached. |
| `session_budget_exceeded` | deny | Session call budget reached. |
| `distinct_tool_budget_exceeded` | deny | Session tried a new tool after the distinct-tool budget. |
| `approval_required` | require approval | Tool, rule, or risk level requires a human decision. |
| `mode_requires_approval` | require approval | `require_approval` mode escalated an otherwise allowed call. |

In `observe` mode, the original effect and reason code are kept; action becomes `allow` and disposition becomes `observed` (or `allowed` when the verdict was allow). In `enforce` mode, dispositions are `allowed`, `blocked`, or `pending`. After an approval wait, dispositions become `approved`, `rejected`, `timeout`, or `cancelled`.

## 5. Role, tool, and risk notes

- MCP tool metadata (descriptions, schemas, declarations) is treated as data, not authorization. Effective authorization comes only from the active policy. The inventory screen separates advertised, observed, and verified-authorization states.
- `owner_risk` from `tool_annotations` raises risk but never lowers the `default_risk` floor.
- For untrusted content, prefer explicit marking with `X-AgentScope-Content-Trust: untrusted` or `_meta["agentscope/untrusted"] = true`. Patterns are a secondary signal.
- Read-only tools need both the owner/annotation mark or rule `read_only: true`. The untrusted content rule and read-only mode depend on this flag.
- Memory tools should use `session_binding` and `memory_guard` together. The binding stops cross-session access; the guard stops writes to reserved keys such as `system:`.

## 6. Approvals

- `require_approval` denies nothing for allowed tools, but pauses for a human decision. Explicit deny rules still block. See [API.md](API.md) for approval endpoints.
- Waiting calls are bounded by `approval.timeout_seconds`. On timeout the decision disposition becomes `timeout`, the traffic disposition becomes `timeout`, and the caller gets JSON-RPC `-32012` (or HTTP 403 `approval_timeout`).
- Rejection returns `-32011` / HTTP 403 `approval_rejected`. Approval resumes the call and returns the upstream result.
- A disconnected caller cancels its wait. There is no background replay.

## 7. Redaction

Redaction is applied to stored traffic, decisions, events, finding evidence, and exports. It does not alter live allowed responses. Redaction rules are part of the compiled policy snapshot, so policy reload also refreshes redaction.

- Header matching is case-insensitive name matching.
- Field matching applies to JSON object keys and form-encoded bodies, including nested objects.
- Pattern redaction replaces the whole matched secret-bearing expression with the field/pattern replacement.
- Sensitive headers and fields are replaced by key name. Inside string values, configured literals are replaced first (longest first), then regex patterns.

Add custom patterns or literals for any secret format that matters to you. Values in `AGENTSCOPE_REDACT_VALUES` are appended as literals. Never put real secrets in the policy file itself.

## 8. Simulator and reload

`POST /api/v1/policy/evaluate` dry-runs a call against the active policy without creating traffic, decisions, or approvals. The Policies page exposes the same check.

`POST /api/v1/policy/reload` recompiles the YAML file and redaction rules. On success it swaps the snapshot, broadcasts `policy.updated`, and returns the new summary. On failure it returns an error and keeps the previous snapshot active.

## 9. Example: tighten a policy

1. Start in `mode: observe` with the new rules. Run normal agent work and compare `effect` with `action` in decisions.
2. Add explicit rules for outbound tools: `require_approval: true`, strict `parameter_schema`, and `session_binding` where the tool accepts a session id.
3. Mark write tools `read_only: false`; mark read tools `read_only: true`. Leave `default_risk: medium` so unknown tools cannot be treated as low risk.
4. Keep `untrusted_content.action: deny` and `applies_to: non_read_only`.
5. Switch to `mode: enforce`, reload, and run the validation lab. All ten checks should pass.
