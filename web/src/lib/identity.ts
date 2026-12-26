// Presentation metadata for the agent registry, trusted identity, and permissions.

export interface MetaTone {
  label: string;
  tone: string;
  dot: string;
}

export function agentStatusMeta(status?: string | null): MetaTone {
  switch (status) {
    case "active":
      return { label: "Active", tone: "border-emerald-500/30 bg-emerald-500/10 text-emerald-300", dot: "bg-emerald-400" };
    case "disabled":
      return { label: "Disabled", tone: "border-slate-500/35 bg-slate-600/15 text-slate-300", dot: "bg-slate-400" };
    case "expired":
      return { label: "Expired", tone: "border-amber-500/30 bg-amber-500/10 text-amber-200", dot: "bg-amber-400" };
    case "unprovisioned":
      return { label: "No credential", tone: "border-cyan-500/25 bg-cyan-500/[0.07] text-cyan-200", dot: "bg-cyan-400" };
    case "unregistered":
      return { label: "Observed", tone: "border-slate-600/50 bg-slate-800/50 text-slate-400", dot: "bg-slate-500" };
    default:
      return { label: status || "Unknown", tone: "border-slate-600/50 bg-slate-800/50 text-slate-400", dot: "bg-slate-500" };
  }
}

export function agentAuthMeta(authStatus?: string | null): MetaTone {
  switch (authStatus) {
    case "active":
      return { label: "Credential active", tone: "border-emerald-500/30 bg-emerald-500/10 text-emerald-300", dot: "bg-emerald-400" };
    case "not_configured":
      return { label: "Credential not configured", tone: "border-cyan-500/25 bg-cyan-500/[0.07] text-cyan-200", dot: "bg-cyan-400" };
    case "revoked":
      return { label: "Credential revoked", tone: "border-red-500/30 bg-red-500/10 text-red-300", dot: "bg-red-400" };
    case "disabled":
      return { label: "Agent disabled", tone: "border-slate-500/35 bg-slate-600/15 text-slate-300", dot: "bg-slate-400" };
    case "expired":
      return { label: "Agent expired", tone: "border-amber-500/30 bg-amber-500/10 text-amber-200", dot: "bg-amber-400" };
    case "none":
      return { label: "Observed, not registered", tone: "border-slate-600/50 bg-slate-800/50 text-slate-400", dot: "bg-slate-500" };
    default:
      return { label: authStatus || "Unknown", tone: "border-slate-600/50 bg-slate-800/50 text-slate-400", dot: "bg-slate-500" };
  }
}

export function permissionStateMeta(state?: string | null): MetaTone {
  switch (state) {
    case "allowed":
      return { label: "Allowed", tone: "border-emerald-500/30 bg-emerald-500/10 text-emerald-300", dot: "bg-emerald-400" };
    case "denied":
      return { label: "Denied", tone: "border-red-500/30 bg-red-500/10 text-red-300", dot: "bg-red-400" };
    case "approval_required":
      return { label: "Approval required", tone: "border-amber-500/30 bg-amber-500/10 text-amber-200", dot: "bg-amber-400" };
    case "conditional":
      return { label: "Conditional", tone: "border-cyan-500/30 bg-cyan-500/10 text-cyan-200", dot: "bg-cyan-400" };
    case "unknown":
      return { label: "Unknown", tone: "border-slate-500/35 bg-slate-600/15 text-slate-300", dot: "bg-slate-400" };
    default:
      return { label: state || "Unknown", tone: "border-slate-600/50 bg-slate-800/50 text-slate-400", dot: "bg-slate-500" };
  }
}

export const PERMISSION_STATES: Array<{ value: string; label: string; description: string }> = [
  { value: "allowed", label: "Allowed", description: "The active policy permits the call with no runtime conditions." },
  { value: "denied", label: "Denied", description: "The active policy denies the call for this role and tool." },
  { value: "approval_required", label: "Approval required", description: "A human operator must approve the call before it can run." },
  { value: "conditional", label: "Conditional", description: "The outcome depends on arguments, content trust, session state, limits, or budgets." },
  { value: "unknown", label: "Unknown", description: "The role, policy, or tool metadata cannot resolve a permission." },
];

export function driftKindMeta(kind?: string | null): MetaTone {
  switch (kind) {
    case "newly_allowed":
      return { label: "Newly allowed", tone: "border-emerald-500/30 bg-emerald-500/10 text-emerald-300", dot: "bg-emerald-400" };
    case "newly_denied":
      return { label: "Newly denied", tone: "border-red-500/30 bg-red-500/10 text-red-300", dot: "bg-red-400" };
    case "newly_require_approval":
      return { label: "New approval required", tone: "border-amber-500/30 bg-amber-500/10 text-amber-200", dot: "bg-amber-400" };
    case "approval_removed":
      return { label: "Approval removed", tone: "border-violet-500/30 bg-violet-500/10 text-violet-200", dot: "bg-violet-400" };
    case "conditional_changed":
      return { label: "Conditional changed", tone: "border-cyan-500/30 bg-cyan-500/10 text-cyan-200", dot: "bg-cyan-400" };
    case "unknown":
      return { label: "Unknown / unresolved", tone: "border-slate-500/35 bg-slate-600/15 text-slate-300", dot: "bg-slate-400" };
    default:
      return { label: kind || "Change", tone: "border-slate-600/50 bg-slate-800/50 text-slate-400", dot: "bg-slate-500" };
  }
}

export const DRIFT_KINDS = [
  "newly_allowed",
  "newly_denied",
  "newly_require_approval",
  "approval_removed",
  "conditional_changed",
  "unknown",
] as const;

export function driftTriggerLabel(trigger?: string | null): string {
  switch (trigger) {
    case "startup":
      return "Startup baseline";
    case "policy.reloaded":
      return "Policy reloaded";
    case "agent.created":
      return "Agent registered";
    case "agent.updated":
      return "Agent updated";
    case "agent.enabled":
      return "Agent enabled";
    case "agent.disabled":
      return "Agent disabled";
    default:
      return trigger || "Snapshot";
  }
}

export function shortHash(value?: string | null, length = 12): string {
  if (!value) return "—";
  return value.length > length ? `${value.slice(0, length)}…` : value;
}

export function auditActionMeta(action: string): { label: string; tone: string } {
  switch (action) {
    case "approval.approved":
      return { label: "Approval approved", tone: "border-emerald-500/25 bg-emerald-500/10 text-emerald-200" };
    case "approval.rejected":
      return { label: "Approval rejected", tone: "border-red-500/25 bg-red-500/10 text-red-200" };
    case "policy.reloaded":
      return { label: "Policy reloaded", tone: "border-cyan-500/25 bg-cyan-500/10 text-cyan-200" };
    case "policy.reload_failed":
      return { label: "Policy reload failed", tone: "border-orange-500/25 bg-orange-500/10 text-orange-200" };
    case "auth.login":
      return { label: "Operator signed in", tone: "border-slate-500/25 bg-slate-500/10 text-slate-200" };
    case "auth.logout":
      return { label: "Operator signed out", tone: "border-slate-500/25 bg-slate-500/10 text-slate-200" };
    case "auth.login_failed":
      return { label: "Sign-in failed", tone: "border-red-500/25 bg-red-500/10 text-red-200" };
    case "agent.registered":
      return { label: "Agent registered", tone: "border-emerald-500/25 bg-emerald-500/10 text-emerald-200" };
    case "agent.updated":
      return { label: "Agent updated", tone: "border-cyan-500/25 bg-cyan-500/10 text-cyan-200" };
    case "agent.role_changed":
      return { label: "Agent role changed", tone: "border-violet-500/25 bg-violet-500/10 text-violet-200" };
    case "agent.enabled":
      return { label: "Agent enabled", tone: "border-emerald-500/25 bg-emerald-500/10 text-emerald-200" };
    case "agent.disabled":
      return { label: "Agent disabled", tone: "border-amber-500/25 bg-amber-500/10 text-amber-200" };
    case "agent.credential_created":
      return { label: "Credential issued", tone: "border-cyan-500/25 bg-cyan-500/10 text-cyan-200" };
    case "agent.credential_rotated":
      return { label: "Credential rotated", tone: "border-cyan-500/25 bg-cyan-500/10 text-cyan-200" };
    case "agent.credential_revoked":
      return { label: "Credential revoked", tone: "border-red-500/25 bg-red-500/10 text-red-200" };
    case "agent.auth_failed":
      return { label: "Agent auth failed", tone: "border-red-500/25 bg-red-500/10 text-red-200" };
    case "permission.snapshot_created":
      return { label: "Permission snapshot", tone: "border-violet-500/25 bg-violet-500/10 text-violet-200" };
    default:
      return { label: action, tone: "border-border bg-secondary text-slate-200" };
  }
}
