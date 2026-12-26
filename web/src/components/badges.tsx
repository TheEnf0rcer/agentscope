import {
  AlertTriangle,
  CircleCheckBig,
  CircleDashed,
  CircleX,
  Clock3,
  ShieldAlert,
  ShieldCheck,
  ShieldQuestion,
  UserCheck,
  type LucideIcon,
} from "lucide-react";
import { cn } from "@/lib/utils";
import {
  authorizationMeta,
  decisionMeta,
  findingStatusMeta,
  healthMeta,
  responseStatusMeta,
  riskTone,
  SEVERITY_LABELS,
  severityTone,
} from "@/lib/format";

export function RiskBadge({ risk, className }: { risk?: string | null; className?: string }) {
  if (!risk) return <span className="text-xs text-slate-600">—</span>;
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1.5 whitespace-nowrap rounded-md border px-2 py-0.5 text-[11px] font-medium capitalize leading-none",
        riskTone(risk),
        className,
      )}
    >
      <span className={cn("size-1.5 rounded-full", risk === "critical" ? "bg-red-400" : risk === "high" ? "bg-orange-400" : risk === "medium" ? "bg-amber-400" : "bg-sky-400")} />
      {risk}
    </span>
  );
}

export function SeverityBadge({ severity, className }: { severity?: string | null; className?: string }) {
  if (!severity) return <span className="text-xs text-slate-600">—</span>;
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1.5 whitespace-nowrap rounded-md border px-2 py-0.5 text-[11px] font-semibold uppercase tracking-wide leading-none",
        severityTone(severity),
        className,
      )}
    >
      {SEVERITY_LABELS[severity] ?? severity}
    </span>
  );
}

export interface DecisionLike {
  policy_mode?: string;
  policy_effect?: string;
  policy_action?: string;
  policy_disposition?: string;
  observed_only?: boolean;
  effect?: string;
  action?: string;
  disposition?: string;
  mode?: string;
}

export function DecisionBadge({ item, className }: { item: DecisionLike; className?: string }) {
  const meta = decisionMeta(item);
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1.5 whitespace-nowrap rounded-md border px-2 py-0.5 text-[11px] font-medium leading-none",
        meta.tone,
        className,
      )}
    >
      <span className={cn("size-1.5 rounded-full", meta.dot)} />
      {meta.label}
    </span>
  );
}

export function ResponseStatusBadge({ status, className }: { status?: string | null; className?: string }) {
  const meta = responseStatusMeta(status);
  return (
    <span
      className={cn(
        "inline-flex items-center whitespace-nowrap rounded-md border px-2 py-0.5 text-[11px] font-medium leading-none",
        meta.tone,
        className,
      )}
    >
      {meta.label}
    </span>
  );
}

export function FindingStatusBadge({ status, className }: { status?: string | null; className?: string }) {
  const meta = findingStatusMeta(status);
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1.5 whitespace-nowrap rounded-md border px-2 py-0.5 text-[11px] font-medium leading-none",
        meta.tone,
        className,
      )}
    >
      <span
        className={cn(
          "size-1.5 rounded-full",
          status === "open" ? "bg-red-400" : status === "resolved" ? "bg-emerald-400" : status === "triaged" ? "bg-cyan-400" : status === "accepted_risk" ? "bg-amber-400" : "bg-slate-400",
        )}
      />
      {meta.label}
    </span>
  );
}

export function AuthBadge({ state, className }: { state?: string | null; className?: string }) {
  const meta = authorizationMeta(state);
  const Icon: LucideIcon = state === "verified" ? ShieldCheck : state === "denied" ? ShieldAlert : ShieldQuestion;
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1.5 whitespace-nowrap rounded-md border px-2 py-0.5 text-[11px] font-medium leading-none",
        meta.tone,
        className,
      )}
    >
      <Icon className="size-3" />
      {meta.label}
    </span>
  );
}

export function HealthBadge({ status, className }: { status?: string | null; className?: string }) {
  const meta = healthMeta(status);
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1.5 whitespace-nowrap rounded-md border px-2 py-0.5 text-[11px] font-medium leading-none",
        meta.tone,
        className,
      )}
    >
      <span
        className={cn(
          "size-1.5 rounded-full",
          meta.dot,
          status !== "healthy" && "animate-pulse",
        )}
      />
      {meta.label}
    </span>
  );
}

export function EventStatusBadge({ status, className }: { status?: string | null; className?: string }) {
  const s = status ?? "ok";
  const map: Record<string, { label: string; tone: string; Icon: LucideIcon }> = {
    ok: { label: "OK", tone: "border-emerald-500/25 bg-emerald-500/10 text-emerald-300", Icon: CircleCheckBig },
    blocked: { label: "Blocked", tone: "border-red-500/25 bg-red-500/10 text-red-300", Icon: CircleX },
    error: { label: "Error", tone: "border-red-500/25 bg-red-500/10 text-red-300", Icon: AlertTriangle },
    pending: { label: "Pending", tone: "border-violet-500/25 bg-violet-500/10 text-violet-200", Icon: Clock3 },
    info: { label: "Info", tone: "border-cyan-500/25 bg-cyan-500/10 text-cyan-200", Icon: CircleDashed },
  };
  const meta = map[s] ?? { label: s, tone: "border-slate-600/40 bg-slate-800/50 text-slate-300", Icon: CircleDashed };
  const Icon = meta.Icon;
  return (
    <span className={cn("inline-flex items-center gap-1 whitespace-nowrap rounded-md border px-1.5 py-0.5 text-[10px] font-medium leading-none", meta.tone, className)}>
      <Icon className="size-3" />
      {meta.label}
    </span>
  );
}

export function RiskIcon({ risk }: { risk?: string | null }) {
  if (risk === "critical" || risk === "high") return <ShieldAlert className="size-3.5 text-orange-300" />;
  if (risk === "medium") return <UserCheck className="size-3.5 text-amber-300" />;
  return <ShieldCheck className="size-3.5 text-emerald-300" />;
}
