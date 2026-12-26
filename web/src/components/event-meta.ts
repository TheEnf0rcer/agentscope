import {
  BrainCircuit,
  Circle,
  CircleCheckBig,
  Database,
  FileInput,
  Scale,
  User,
  UserCheck,
  Wrench,
  PackageCheck,
  type LucideIcon,
} from "lucide-react";

export interface EventMeta {
  label: string;
  shortLabel: string;
  color: string;
  bg: string;
  icon: LucideIcon;
}

export const EVENT_META: Record<string, EventMeta> = {
  user_request: {
    label: "User request",
    shortLabel: "User",
    color: "#38bdf8",
    bg: "rgba(56,189,248,0.10)",
    icon: User,
  },
  model_invocation: {
    label: "Model invocation",
    shortLabel: "Model",
    color: "#a78bfa",
    bg: "rgba(167,139,250,0.10)",
    icon: BrainCircuit,
  },
  external_content: {
    label: "External content",
    shortLabel: "External",
    color: "#fbbf24",
    bg: "rgba(251,191,36,0.10)",
    icon: FileInput,
  },
  tool_request: {
    label: "Tool request",
    shortLabel: "Tool call",
    color: "#22d3ee",
    bg: "rgba(34,211,238,0.10)",
    icon: Wrench,
  },
  policy_evaluation: {
    label: "Policy evaluation",
    shortLabel: "Policy",
    color: "#818cf8",
    bg: "rgba(129,140,248,0.10)",
    icon: Scale,
  },
  approval_decision: {
    label: "Approval decision",
    shortLabel: "Approval",
    color: "#fb923c",
    bg: "rgba(251,146,60,0.10)",
    icon: UserCheck,
  },
  tool_response: {
    label: "Tool response",
    shortLabel: "Response",
    color: "#34d399",
    bg: "rgba(52,211,153,0.10)",
    icon: PackageCheck,
  },
  memory_operation: {
    label: "Memory operation",
    shortLabel: "Memory",
    color: "#2dd4bf",
    bg: "rgba(45,212,191,0.10)",
    icon: Database,
  },
  final_response: {
    label: "Final response",
    shortLabel: "Final",
    color: "#4ade80",
    bg: "rgba(74,222,128,0.10)",
    icon: CircleCheckBig,
  },
};

export const FALLBACK_EVENT_META: EventMeta = {
  label: "Event",
  shortLabel: "Event",
  color: "#94a3b8",
  bg: "rgba(148,163,184,0.10)",
  icon: Circle,
};

export function eventMeta(type?: string | null): EventMeta {
  return (type && EVENT_META[type]) || FALLBACK_EVENT_META;
}

export function eventStatusTone(status?: string | null): string {
  switch (status) {
    case "blocked":
      return "border-red-500/30 bg-red-500/10 text-red-300";
    case "error":
      return "border-red-500/30 bg-red-500/10 text-red-300";
    case "pending":
      return "border-violet-500/30 bg-violet-500/10 text-violet-200";
    case "info":
      return "border-cyan-500/30 bg-cyan-500/10 text-cyan-200";
    default:
      return "border-emerald-500/25 bg-emerald-500/10 text-emerald-300";
  }
}
