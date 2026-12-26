import { CircleAlert, Eye, Radio, ShieldQuestion } from "lucide-react";
import { confidenceMeta, evidenceMeta, sensitivityMeta, trustMeta } from "@/lib/provenance";
import { cn } from "@/lib/utils";

interface BadgeProps {
  value?: string | null;
  className?: string;
  compact?: boolean;
}

export function SensitivityBadge({ value, className, compact = false }: BadgeProps) {
  const m = sensitivityMeta(value);
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1.5 whitespace-nowrap rounded-md border px-2 py-0.5 text-[10px] font-medium leading-none",
        m.tone,
        className,
      )}
      title={`Sensitivity classification: ${m.label}`}
    >
      <span className={cn("size-1.5 rounded-full", m.dot)} />
      {compact ? m.label.replace("Unknown ", "? ") : m.label}
    </span>
  );
}

export function TrustBadge({ value, className, compact = false }: BadgeProps) {
  const m = trustMeta(value);
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1.5 whitespace-nowrap rounded-md border px-2 py-0.5 text-[10px] font-medium leading-none",
        m.tone,
        className,
      )}
      title={`Trust classification: ${m.label}`}
    >
      <span className={cn("size-1.5 rounded-full", m.dot)} />
      {compact ? ((value || "unknown").toLowerCase() === "unknown" ? "? trust" : m.label.replace(" trust", "")) : m.label}
    </span>
  );
}

export function ConfidenceBadge({ value, className, compact = false }: BadgeProps) {
  const m = confidenceMeta(value);
  return (
    <span
      className={cn(
        "inline-flex items-center whitespace-nowrap rounded-md border px-2 py-0.5 text-[10px] font-medium leading-none",
        m.tone,
        className,
      )}
      title={`Evidence confidence: ${m.label}`}
    >
      {compact ? `${m.label.split(" ")[0]} conf.` : m.label}
    </span>
  );
}

export function EvidenceBadge({ value, className }: BadgeProps) {
  const m = evidenceMeta(value);
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1.5 whitespace-nowrap rounded-md border border-border bg-[#0b121b] px-2 py-0.5 text-[10px] font-medium leading-none text-slate-300",
        className,
      )}
      title={m.description}
    >
      <span
        className="inline-block h-0 w-4 border-t-2"
        style={{ borderColor: m.color, borderTopStyle: value === "inference" ? "dotted" : value === "direct_observation" ? "solid" : "dashed" }}
      />
      {m.label}
    </span>
  );
}

/** Shows who reported an event: the proxy (observed) or the calling agent (unverified claim). */
export function OriginBadge({ origin, className }: { origin?: string | null; className?: string }) {
  if (!origin) return null;
  if (origin === "agent_reported") {
    return (
      <span
        className={cn(
          "inline-flex items-center gap-1 whitespace-nowrap rounded border border-amber-500/30 bg-amber-500/10 px-1.5 py-0.5 text-[9px] font-semibold uppercase tracking-wide text-amber-200",
          className,
        )}
        title="Agent-reported event. AgentScope did not observe this event in proxy traffic; treat it as unverified."
      >
        <Radio className="size-2.5" />
        Agent reported · unverified
      </span>
    );
  }
  if (origin === "proxy_observed") {
    return (
      <span
        className={cn(
          "inline-flex items-center gap-1 whitespace-nowrap rounded border border-cyan-500/20 bg-cyan-500/[0.07] px-1.5 py-0.5 text-[9px] font-semibold uppercase tracking-wide text-cyan-200/90",
          className,
        )}
        title="Proxy-observed event recorded by the AgentScope backend."
      >
        <Eye className="size-2.5" />
        Proxy observed
      </span>
    );
  }
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1 whitespace-nowrap rounded border border-slate-600/40 bg-slate-800/50 px-1.5 py-0.5 text-[9px] font-semibold uppercase tracking-wide text-slate-300",
        className,
      )}
      title="The event origin is not recorded. Treat evidence as unknown."
    >
      <ShieldQuestion className="size-2.5" />
      Origin unknown
    </span>
  );
}

/** Marks audit identities that are not backed by a trusted principal. Backfilled rows
 * with no actor source, or rows explicitly marked legacy_unverified, get the legacy
 * label; new unauthenticated events get a separate unverified label. */
export function LegacyActorBadge({ verified, source, className }: { verified?: boolean; source?: string; className?: string }) {
  const legacy = source === "legacy_unverified" || (verified === false && !source);
  if (legacy) {
    return (
      <span
        className={cn(
          "inline-flex items-center gap-1 whitespace-nowrap rounded border border-amber-500/30 bg-amber-500/10 px-1.5 py-0.5 text-[9px] font-semibold uppercase tracking-wide text-amber-200",
          className,
        )}
        title="Legacy audit identity: this row was backfilled before actor verification existed and is not verified."
      >
        <CircleAlert className="size-2.5" />
        Legacy (unverified)
      </span>
    );
  }
  if (verified === false) {
    return (
      <span
        className={cn(
          "inline-flex items-center gap-1 whitespace-nowrap rounded border border-slate-500/30 bg-slate-500/10 px-1.5 py-0.5 text-[9px] font-semibold uppercase tracking-wide text-slate-300",
          className,
        )}
        title="This audit event has no verified actor identity (for example a failed sign-in or unknown agent credential)."
      >
        <ShieldQuestion className="size-2.5" />
        Unverified actor
      </span>
    );
  }
  return null;
}
