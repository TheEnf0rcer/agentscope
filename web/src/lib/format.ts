import type { Approval } from "./types";

export function formatTimestamp(value?: string | null, opts?: Intl.DateTimeFormatOptions): string {
  if (!value) return "—";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return new Intl.DateTimeFormat(undefined, {
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    ...opts,
  }).format(date);
}

export function formatTime(value?: string | null): string {
  if (!value) return "—";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return new Intl.DateTimeFormat(undefined, {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false,
  }).format(date);
}

export function formatRelative(value?: string | null): string {
  if (!value) return "—";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  const diffMs = date.getTime() - Date.now();
  const abs = Math.abs(diffMs);
  if (abs < 5_000) return "just now";
  const rtf = new Intl.RelativeTimeFormat(undefined, { numeric: "auto" });
  if (abs < 60_000) return rtf.format(Math.round(diffMs / 1000), "second");
  if (abs < 3_600_000) return rtf.format(Math.round(diffMs / 60_000), "minute");
  if (abs < 86_400_000) return rtf.format(Math.round(diffMs / 3_600_000), "hour");
  return rtf.format(Math.round(diffMs / 86_400_000), "day");
}

export function formatDuration(ms?: number | null): string {
  if (ms === undefined || ms === null || Number.isNaN(ms)) return "—";
  if (ms < 1) return "<1 ms";
  if (ms < 1000) return `${Math.round(ms)} ms`;
  if (ms < 60_000) return `${(ms / 1000).toFixed(ms < 10_000 ? 2 : 1)} s`;
  const minutes = Math.floor(ms / 60_000);
  const seconds = Math.round((ms % 60_000) / 1000);
  return `${minutes}m ${seconds}s`;
}

export function formatNumber(value?: number | null): string {
  if (value === undefined || value === null || Number.isNaN(value)) return "—";
  return new Intl.NumberFormat().format(value);
}

export function formatPercent(rate?: number | null, digits = 0): string {
  if (rate === undefined || rate === null || Number.isNaN(rate)) return "—";
  return `${(rate * 100).toFixed(digits)}%`;
}

export function formatLatency(ms?: number | null): string {
  if (ms === undefined || ms === null || Number.isNaN(ms)) return "—";
  if (ms === 0) return "0 ms";
  if (ms < 10) return `${ms.toFixed(1)} ms`;
  return `${Math.round(ms)} ms`;
}

export function prettyJson(value: unknown): string {
  if (value === undefined) return "No data";
  if (value === null) return "null";
  if (typeof value === "string") {
    const trimmed = value.trim();
    if ((trimmed.startsWith("{") && trimmed.endsWith("}")) || (trimmed.startsWith("[") && trimmed.endsWith("]"))) {
      try {
        return JSON.stringify(JSON.parse(value), null, 2);
      } catch {
        return value;
      }
    }
    return value;
  }
  try {
    return JSON.stringify(value, null, 2);
  } catch {
    return String(value);
  }
}

export function truncateMiddle(value: string, start = 10, end = 6): string {
  if (!value) return "—";
  if (value.length <= start + end + 1) return value;
  return `${value.slice(0, start)}…${value.slice(-end)}`;
}

// ---------- Risk / severity ----------

export const RISK_ORDER: Record<string, number> = { critical: 4, high: 3, medium: 2, low: 1, "": 0 };
export const SEVERITY_ORDER: Record<string, number> = { critical: 4, high: 3, medium: 2, low: 1 };

export const SEVERITY_COLORS: Record<string, string> = {
  critical: "#ef4444",
  high: "#f97316",
  medium: "#eab308",
  low: "#38bdf8",
};

export const SEVERITY_LABELS: Record<string, string> = {
  critical: "Critical",
  high: "High",
  medium: "Medium",
  low: "Low",
};

export function riskTone(risk?: string | null): string {
  switch (risk) {
    case "critical":
      return "border-red-500/30 bg-red-500/10 text-red-300";
    case "high":
      return "border-orange-500/30 bg-orange-500/10 text-orange-300";
    case "medium":
      return "border-amber-500/30 bg-amber-500/10 text-amber-200";
    case "low":
      return "border-sky-500/30 bg-sky-500/10 text-sky-300";
    default:
      return "border-slate-600/40 bg-slate-800/50 text-slate-400";
  }
}

// ---------- Decision labels ----------

export interface DecisionMeta {
  label: string;
  tone: string;
  dot: string;
}

export function decisionMeta(item: {
  policy_mode?: string;
  policy_effect?: string;
  policy_action?: string;
  policy_disposition?: string;
  observed_only?: boolean;
  effect?: string;
  action?: string;
  disposition?: string;
  mode?: string;
}): DecisionMeta {
  const mode = item.policy_mode ?? item.mode ?? "";
  const effect = item.policy_effect ?? item.effect ?? "";
  const action = item.policy_action ?? item.action ?? "";
  const disposition = item.policy_disposition ?? item.disposition ?? "";
  const observed = item.observed_only === true || disposition === "observed" || (mode === "observe" && effect !== "" && effect !== "allow");

  if (observed) {
    if (effect === "require_approval") {
      return {
        label: "Observed · would ask approval",
        tone: "border-violet-500/30 bg-violet-500/10 text-violet-200",
        dot: "bg-violet-400",
      };
    }
    if (effect === "deny") {
      return {
        label: "Observed · would deny",
        tone: "border-amber-500/30 bg-amber-500/10 text-amber-200",
        dot: "bg-amber-400",
      };
    }
    return { label: "Observed", tone: "border-slate-600/40 bg-slate-800/50 text-slate-300", dot: "bg-slate-400" };
  }

  switch (disposition) {
    case "blocked":
      return { label: "Blocked", tone: "border-red-500/30 bg-red-500/10 text-red-300", dot: "bg-red-400" };
    case "approved":
      return { label: "Approved", tone: "border-emerald-500/30 bg-emerald-500/10 text-emerald-300", dot: "bg-emerald-400" };
    case "rejected":
      return { label: "Rejected", tone: "border-red-500/30 bg-red-500/10 text-red-300", dot: "bg-red-400" };
    case "timeout":
      return { label: "Approval timeout", tone: "border-amber-500/30 bg-amber-500/10 text-amber-200", dot: "bg-amber-400" };
    case "cancelled":
      return { label: "Cancelled", tone: "border-slate-600/40 bg-slate-800/50 text-slate-300", dot: "bg-slate-400" };
    case "pending":
      return { label: "Approval pending", tone: "border-violet-500/30 bg-violet-500/10 text-violet-200", dot: "bg-violet-400" };
    case "not_evaluated":
      return { label: "Not evaluated", tone: "border-slate-700/60 bg-slate-800/40 text-slate-400", dot: "bg-slate-500" };
    case "allowed":
      if (action === "deny") {
        return { label: "Blocked", tone: "border-red-500/30 bg-red-500/10 text-red-300", dot: "bg-red-400" };
      }
      if (action === "require_approval") {
        return { label: "Approval required", tone: "border-violet-500/30 bg-violet-500/10 text-violet-200", dot: "bg-violet-400" };
      }
      return { label: "Allowed", tone: "border-emerald-500/30 bg-emerald-500/10 text-emerald-300", dot: "bg-emerald-400" };
    default:
      break;
  }
  if (action === "deny") return { label: "Blocked", tone: "border-red-500/30 bg-red-500/10 text-red-300", dot: "bg-red-400" };
  if (action === "require_approval") return { label: "Approval required", tone: "border-violet-500/30 bg-violet-500/10 text-violet-200", dot: "bg-violet-400" };
  if (action === "allow") return { label: "Allowed", tone: "border-emerald-500/30 bg-emerald-500/10 text-emerald-300", dot: "bg-emerald-400" };
  return { label: "Not evaluated", tone: "border-slate-700/60 bg-slate-800/40 text-slate-400", dot: "bg-slate-500" };
}

// ---------- Response status ----------

export function responseStatusMeta(status?: string | null): { label: string; tone: string } {
  switch (status) {
    case "ok":
      return { label: "OK", tone: "border-emerald-500/25 bg-emerald-500/10 text-emerald-300" };
    case "policy_blocked":
      return { label: "Policy blocked", tone: "border-red-500/25 bg-red-500/10 text-red-300" };
    case "rpc_error":
      return { label: "RPC error", tone: "border-orange-500/25 bg-orange-500/10 text-orange-300" };
    case "approval_pending":
      return { label: "Approval pending", tone: "border-violet-500/25 bg-violet-500/10 text-violet-200" };
    case "upstream_error":
      return { label: "Upstream error", tone: "border-red-500/25 bg-red-500/10 text-red-300" };
    case "cancelled":
      return { label: "Cancelled", tone: "border-slate-600/40 bg-slate-800/50 text-slate-300" };
    case "pending":
      return { label: "In flight", tone: "border-cyan-500/25 bg-cyan-500/10 text-cyan-200" };
    default:
      return { label: status || "Unknown", tone: "border-slate-600/40 bg-slate-800/50 text-slate-300" };
  }
}

// ---------- Findings ----------

export function severityTone(severity?: string | null): string {
  return riskTone(severity);
}

export function findingStatusMeta(status?: string | null): { label: string; tone: string } {
  switch (status) {
    case "open":
      return { label: "Open", tone: "border-red-500/25 bg-red-500/10 text-red-300" };
    case "triaged":
      return { label: "Triaged", tone: "border-cyan-500/25 bg-cyan-500/10 text-cyan-200" };
    case "accepted_risk":
      return { label: "Accepted risk", tone: "border-amber-500/25 bg-amber-500/10 text-amber-200" };
    case "false_positive":
      return { label: "False positive", tone: "border-slate-600/40 bg-slate-800/50 text-slate-300" };
    case "resolved":
      return { label: "Resolved", tone: "border-emerald-500/25 bg-emerald-500/10 text-emerald-300" };
    default:
      return { label: status || "Unknown", tone: "border-slate-600/40 bg-slate-800/50 text-slate-300" };
  }
}

export const FINDING_STATUSES: Array<{ value: string; label: string }> = [
  { value: "open", label: "Open" },
  { value: "triaged", label: "Triaged" },
  { value: "accepted_risk", label: "Accepted risk" },
  { value: "false_positive", label: "False positive" },
  { value: "resolved", label: "Resolved" },
];

export function authorizationMeta(state?: string | null): { label: string; tone: string; dot: string } {
  switch (state) {
    case "verified":
      return { label: "Verified", tone: "border-emerald-500/30 bg-emerald-500/10 text-emerald-300", dot: "bg-emerald-400" };
    case "denied":
      return { label: "Not granted", tone: "border-red-500/30 bg-red-500/10 text-red-300", dot: "bg-red-400" };
    case "unverified":
      return { label: "Unverified", tone: "border-amber-500/30 bg-amber-500/10 text-amber-200", dot: "bg-amber-400" };
    default:
      return { label: "Unknown", tone: "border-slate-600/40 bg-slate-800/50 text-slate-400", dot: "bg-slate-500" };
  }
}

export function healthMeta(status?: string | null): { label: string; tone: string; dot: string } {
  switch (status) {
    case "healthy":
      return { label: "Healthy", tone: "border-emerald-500/30 bg-emerald-500/10 text-emerald-300", dot: "bg-emerald-400" };
    case "degraded":
      return { label: "Degraded", tone: "border-amber-500/30 bg-amber-500/10 text-amber-200", dot: "bg-amber-400" };
    case "down":
      return { label: "Down", tone: "border-red-500/30 bg-red-500/10 text-red-300", dot: "bg-red-400" };
    default:
      return { label: status || "Unknown", tone: "border-slate-600/40 bg-slate-800/50 text-slate-400", dot: "bg-slate-500" };
  }
}

export function severityRank(value?: string | null): number {
  return SEVERITY_ORDER[value ?? ""] ?? 0;
}

export function approvalIsExpired(approval: Approval): boolean {
  if (!approval.expires_at) return false;
  const expires = new Date(approval.expires_at).getTime();
  return !Number.isNaN(expires) && expires < Date.now();
}

export function formatBucketLabel(bucket: string): string {
  const date = new Date(bucket);
  if (Number.isNaN(date.getTime())) return bucket;
  return new Intl.DateTimeFormat(undefined, { hour: "2-digit", minute: "2-digit", hour12: false }).format(date);
}
