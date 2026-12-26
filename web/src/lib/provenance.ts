import {
  Bot,
  Brain,
  Bug,
  Database,
  FileText,
  Network,
  ShieldCheck,
  UserCheck,
  Wrench,
  type LucideIcon,
} from "lucide-react";
import type { ProvenanceNode } from "./types";

export interface NodeTypeMeta {
  label: string;
  icon: LucideIcon;
  color: string;
  background: string;
  description: string;
}

export const NODE_TYPE_META: Record<string, NodeTypeMeta> = {
  agent: {
    label: "Agent",
    icon: Bot,
    color: "#38bdf8",
    background: "rgba(56,189,248,0.10)",
    description: "Registered or observed AI agent that initiates operations.",
  },
  external_content: {
    label: "External content",
    icon: FileText,
    color: "#c084fc",
    background: "rgba(192,132,252,0.10)",
    description: "Content returned by a tool, resource, memory or agent report. Content is not trusted because it exists.",
  },
  tool: {
    label: "Tool",
    icon: Wrench,
    color: "#22d3ee",
    background: "rgba(34,211,238,0.10)",
    description: "MCP tool call or fixed HTTP tool invocation observed by the proxy or gateway.",
  },
  resource: {
    label: "Resource",
    icon: Database,
    color: "#34d399",
    background: "rgba(52,211,153,0.10)",
    description: "Configured MCP resource read. Query strings are removed from the stored URI.",
  },
  memory: {
    label: "Memory",
    icon: Brain,
    color: "#a78bfa",
    background: "rgba(167,139,250,0.10)",
    description: "Configured memory operation against a registered memory integration.",
  },
  policy: {
    label: "Policy",
    icon: ShieldCheck,
    color: "#fbbf24",
    background: "rgba(251,191,36,0.10)",
    description: "Deterministic policy decision recorded by the backend policy engine.",
  },
  approval: {
    label: "Approval",
    icon: UserCheck,
    color: "#f59e0b",
    background: "rgba(245,158,11,0.10)",
    description: "Human approval record attached to an operation. Invalidated approvals are marked.",
  },
  destination: {
    label: "Destination",
    icon: Network,
    color: "#fb7185",
    background: "rgba(251,113,133,0.10)",
    description: "Configured tool destination derived from registered metadata. Missing metadata leaves it unknown.",
  },
  finding: {
    label: "Security finding",
    icon: Bug,
    color: "#f87171",
    background: "rgba(248,113,113,0.12)",
    description: "Defensive security finding generated from sanitised evidence for this trace.",
  },
};

const FALLBACK_NODE_META: NodeTypeMeta = {
  label: "Node",
  icon: Network,
  color: "#94a3b8",
  background: "rgba(148,163,184,0.10)",
  description: "Provenance node.",
};

export function nodeTypeMeta(type?: string | null): NodeTypeMeta {
  return (type && NODE_TYPE_META[type]) || FALLBACK_NODE_META;
}

export function sensitivityMeta(value?: string | null): { label: string; tone: string; dot: string } {
  switch ((value || "unknown").toLowerCase()) {
    case "public":
      return { label: "Public", tone: "border-emerald-500/25 bg-emerald-500/10 text-emerald-200", dot: "bg-emerald-400" };
    case "internal":
      return { label: "Internal", tone: "border-sky-500/25 bg-sky-500/10 text-sky-200", dot: "bg-sky-400" };
    case "confidential":
      return { label: "Confidential", tone: "border-amber-500/25 bg-amber-500/10 text-amber-200", dot: "bg-amber-400" };
    case "restricted":
      return { label: "Restricted", tone: "border-orange-500/30 bg-orange-500/10 text-orange-200", dot: "bg-orange-400" };
    case "credential":
      return { label: "Credential", tone: "border-red-500/30 bg-red-500/10 text-red-200", dot: "bg-red-400" };
    default:
      return { label: "Unknown sensitivity", tone: "border-slate-600/40 bg-slate-800/50 text-slate-300", dot: "bg-slate-400" };
  }
}

export function trustMeta(value?: string | null): { label: string; tone: string; dot: string } {
  switch ((value || "unknown").toLowerCase()) {
    case "trusted":
      return { label: "Trusted", tone: "border-emerald-500/25 bg-emerald-500/10 text-emerald-200", dot: "bg-emerald-400" };
    case "untrusted":
      return { label: "Untrusted", tone: "border-red-500/30 bg-red-500/10 text-red-200", dot: "bg-red-400" };
    case "mixed":
      return { label: "Mixed trust", tone: "border-amber-500/25 bg-amber-500/10 text-amber-200", dot: "bg-amber-400" };
    default:
      return { label: "Unknown trust", tone: "border-slate-600/40 bg-slate-800/50 text-slate-300", dot: "bg-slate-400" };
  }
}

export function confidenceMeta(value?: string | null): { label: string; tone: string } {
  switch ((value || "unknown").toLowerCase()) {
    case "high":
      return { label: "High confidence", tone: "border-cyan-500/25 bg-cyan-500/10 text-cyan-200" };
    case "medium":
      return { label: "Medium confidence", tone: "border-amber-500/25 bg-amber-500/10 text-amber-200" };
    case "low":
      return { label: "Low confidence", tone: "border-orange-500/25 bg-orange-500/10 text-orange-200" };
    default:
      return { label: "Unknown confidence", tone: "border-slate-600/40 bg-slate-800/50 text-slate-300" };
  }
}

export interface EvidenceMeta {
  label: string;
  shortLabel: string;
  color: string;
  dash?: string;
  description: string;
}

export function evidenceMeta(type?: string | null): EvidenceMeta {
  switch (type) {
    case "direct_observation":
      return {
        label: "Directly observed",
        shortLabel: "Direct",
        color: "#38bdf8",
        description: "Observed by the AgentScope proxy, HTTP gateway or backend. Solid line.",
      };
    case "agent_report":
      return {
        label: "Agent-reported",
        shortLabel: "Reported",
        color: "#f59e0b",
        dash: "7 4",
        description: "Claimed by the calling agent. Not independently observed. Dashed line.",
      };
    case "correlation":
      return {
        label: "Correlated",
        shortLabel: "Correlated",
        color: "#fb923c",
        dash: "4 4",
        description: "Shared trace, session and field names suggest a possible link. Not a confirmed transfer. Dashed line.",
      };
    case "inference":
      return {
        label: "Inferred",
        shortLabel: "Inferred",
        color: "#a78bfa",
        dash: "1 5",
        description: "Derived possibility such as missing destination metadata or possible reach. Dotted line.",
      };
    default:
      return {
        label: "Unknown evidence",
        shortLabel: "Unknown",
        color: "#94a3b8",
        dash: "2 4",
        description: "Evidence type is not recorded.",
      };
  }
}

export const EVIDENCE_ORDER = ["direct_observation", "agent_report", "correlation", "inference"] as const;

const RELATIONSHIP_LABELS: Record<string, string> = {
  invoked_tool: "invoked tool",
  returned_content: "returned content",
  accessed_resource: "accessed resource",
  used_memory: "used memory",
  sent_to: "sent to destination",
  evaluated_by: "evaluated by policy",
  requires_approval: "requires approval",
  approval_decision: "approval decision",
  reported_event: "reported event",
  correlated_with: "correlated with",
  may_reach: "may reach",
  generated_finding: "generated finding",
  related_to: "related to",
};

export function relationshipLabel(type?: string | null): string {
  if (!type) return "related to";
  return RELATIONSHIP_LABELS[type] ?? type.replace(/_/g, " ");
}

export function actionStateLabel(state?: string | null): string {
  switch (state) {
    case "proposed":
      return "Proposed";
    case "blocked":
      return "Blocked";
    case "approved":
      return "Approved";
    case "completed":
      return "Completed";
    case "pending":
      return "Pending approval";
    default:
      return state || "Unknown";
  }
}

function str(value: unknown): string {
  return typeof value === "string" ? value : "";
}

/** Human-readable primary label for a provenance node, derived from privacy-safe metadata. */
export function provenanceNodeTitle(node: ProvenanceNode): string {
  const meta = (node.metadata ?? {}) as Record<string, unknown>;
  switch (node.node_type) {
    case "agent":
      return node.agent_id || "Unknown agent";
    case "finding":
      return str(meta.title) || "Security finding";
    case "tool":
      return node.tool_id || "Unknown tool";
    case "destination":
      return node.destination_id || "Unknown destination";
    case "resource":
      return str(meta.resource_uri) || node.tool_id || "Unknown resource";
    case "memory":
      return node.tool_id || str(meta.memory_integration) || "Unknown memory";
    case "policy": {
      const effect = str(meta.effect);
      const disposition = str(meta.disposition);
      return [effect, disposition].filter(Boolean).join(" · ") || "Policy evaluation";
    }
    case "approval":
      return `Approval · ${str(meta.status) || "unknown"}`;
    case "external_content": {
      const tool = str(meta.tool_name);
      const origin = str(meta.origin);
      if (origin === "agent_reported") return `Reported: ${str(meta.event_type) || "agent event"}`;
      return tool ? `${tool} response` : "External content";
    }
    default:
      return node.source_id || node.tool_id || node.id;
  }
}

/** Short secondary line that explains the node's role and key identifiers. */
export function provenanceNodeSubtitle(node: ProvenanceNode): string {
  const meta = (node.metadata ?? {}) as Record<string, unknown>;
  switch (node.node_type) {
    case "agent":
      return node.session_id ? `Session ${node.session_id}` : "Agent identity";
    case "finding":
      return [str(meta.severity), str(meta.status)].filter(Boolean).join(" · ") || "Defensive finding";
    case "tool":
      return str(meta.server_id) || node.destination_id || "Observed tool";
    case "destination":
      return meta.known === false ? "Metadata missing — actual destination unknown" : "Configured tool destination";
    case "resource":
      return str(meta.server_id) || "Observed resource read";
    case "memory":
      return str(meta.memory_integration) || str(meta.server_id) || "Configured memory operation";
    case "policy":
      return str(meta.reason_code) || "Deterministic policy decision";
    case "approval":
      return str(meta.status) === "pending" ? "Waiting for a reviewer" : "Human approval record";
    case "external_content":
      return str(meta.origin) === "agent_reported" ? "Unverified agent claim" : "Returned content (sanitised metadata)";
    default:
      return node.source_id || node.id;
  }
}
