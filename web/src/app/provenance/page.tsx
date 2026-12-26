"use client";

import Link from "next/link";
import { FormEvent, useCallback, useEffect, useMemo, useState } from "react";
import {
  Activity,
  Bot,
  Bug,
  ChevronsDownUp,
  ChevronsUpDown,
  CircleAlert,
  Clock3,
  ExternalLink,
  FilterX,
  Info,
  LayoutGrid,
  LockKeyhole,
  Maximize2,
  Network,
  RefreshCw,
  RotateCcw,
  Search,
  ShieldAlert,
  Workflow,
  X,
} from "lucide-react";
import { DecisionBadge, FindingStatusBadge, RiskBadge, SeverityBadge } from "@/components/badges";
import { EventTimeline } from "@/components/event-timeline";
import { DataFlowGraph } from "@/components/graph/data-flow-graph";
import { JsonViewer } from "@/components/json-viewer";
import { PageHeader } from "@/components/page-header";
import {
  ConfidenceBadge,
  EvidenceBadge,
  SensitivityBadge,
  TrustBadge,
} from "@/components/provenance-badges";
import { EmptyState, ErrorBanner, Notice, Spinner } from "@/components/states";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Skeleton } from "@/components/ui/skeleton";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { api, errorMessage } from "@/lib/api";
import { formatRelative, formatTimestamp } from "@/lib/format";
import { useLoader, useUrlParam } from "@/lib/hooks";
import {
  EVIDENCE_ORDER,
  NODE_TYPE_META,
  actionStateLabel,
  confidenceMeta,
  evidenceMeta,
  nodeTypeMeta,
  provenanceNodeSubtitle,
  provenanceNodeTitle,
  relationshipLabel,
  sensitivityMeta,
  trustMeta,
} from "@/lib/provenance";
import type {
  Finding,
  ProvenanceAnalysis,
  ProvenanceNode,
  ProvenanceNodeDetail,
  ProvenanceQuery,
} from "@/lib/types";
import { cn } from "@/lib/utils";
import { useLiveRefresh } from "@/lib/ws";

interface Filters {
  trace: string;
  agent: string;
  session: string;
  nodeType: string;
  sensitivity: string;
  trust: string;
  confidence: string;
  timeRange: string;
  q: string;
  findingsOnly: boolean;
}

const EMPTY_FILTERS: Filters = {
  trace: "",
  agent: "",
  session: "",
  nodeType: "all",
  sensitivity: "all",
  trust: "all",
  confidence: "all",
  timeRange: "all",
  q: "",
  findingsOnly: false,
};

const TIME_RANGE_MS: Record<string, number> = {
  "1h": 60 * 60 * 1000,
  "24h": 24 * 60 * 60 * 1000,
  "7d": 7 * 24 * 60 * 60 * 1000,
};

const SENSITIVITY_OPTIONS = ["all", "public", "internal", "confidential", "restricted", "credential", "unknown"];
const TRUST_OPTIONS = ["all", "trusted", "untrusted", "mixed", "unknown"];
const CONFIDENCE_OPTIONS = ["all", "high", "medium", "low", "unknown"];
const NODE_TYPE_OPTIONS = ["all", ...Object.keys(NODE_TYPE_META)];
const TIME_OPTIONS = [
  { value: "all", label: "All time" },
  { value: "1h", label: "Last hour" },
  { value: "24h", label: "Last 24 hours" },
  { value: "7d", label: "Last 7 days" },
];

const ANALYSIS_LABEL: Record<string, string> = { complete: "Complete", incomplete: "Incomplete" };

function buildQuery(filters: Filters): ProvenanceQuery {
  const params: ProvenanceQuery = {
    trace_id: filters.trace.trim() || undefined,
    agent_id: filters.agent.trim() || undefined,
    session_id: filters.session.trim() || undefined,
    node_type: filters.nodeType !== "all" ? filters.nodeType : undefined,
    sensitivity: filters.sensitivity !== "all" ? filters.sensitivity : undefined,
    trust: filters.trust !== "all" ? filters.trust : undefined,
    confidence: filters.confidence !== "all" ? filters.confidence : undefined,
    q: filters.q.trim() || undefined,
    findings_only: filters.findingsOnly || undefined,
    limit: 400,
  };
  const span = TIME_RANGE_MS[filters.timeRange];
  if (span) params.since = new Date(Date.now() - span).toISOString();
  return params;
}

function MetaTile({ label, children, className }: { label: string; children: React.ReactNode; className?: string }) {
  return (
    <div className={cn("min-w-0 rounded-lg border border-border/70 bg-[#080d14] px-3 py-2.5", className)}>
      <div className="text-[10px] font-medium uppercase tracking-[0.12em] text-slate-500">{label}</div>
      <div className="mt-1 break-words text-xs text-slate-200">{children}</div>
    </div>
  );
}

function FilterSelect({
  label,
  value,
  onChange,
  options,
  labels,
}: {
  label: string;
  value: string;
  onChange: (value: string) => void;
  options: string[];
  labels?: Record<string, string>;
}) {
  return (
    <div className="min-w-0">
      <label className="mb-1 block text-[10px] font-medium uppercase tracking-[0.12em] text-slate-500">{label}</label>
      <Select value={value} onValueChange={onChange}>
        <SelectTrigger className="h-9" aria-label={label}>
          <SelectValue />
        </SelectTrigger>
        <SelectContent>
          {options.map((option) => (
            <SelectItem key={option} value={option}>
              {labels?.[option] ?? (option === "all" ? `All ${label.toLowerCase()}` : option.charAt(0).toUpperCase() + option.slice(1))}
            </SelectItem>
          ))}
        </SelectContent>
      </Select>
    </div>
  );
}

function AnalysisBanner({ analysis }: { analysis?: ProvenanceAnalysis | null }) {
  if (!analysis) {
    return (
      <div className="flex items-start gap-2 rounded-lg border border-border bg-[#080d14] px-3 py-2.5 text-[11px] leading-relaxed text-slate-400">
        <Info className="mt-0.5 size-3.5 shrink-0 text-slate-500" />
        No provenance analysis is stored for this trace yet. Missing analysis is shown as unknown; use Re-analyze trace to run it.
      </div>
    );
  }
  const complete = analysis.status === "complete";
  return (
    <div
      className={cn(
        "rounded-lg border px-3 py-2.5 text-[11px] leading-relaxed",
        complete ? "border-emerald-500/25 bg-emerald-500/[0.06] text-emerald-100" : "border-amber-500/30 bg-amber-500/[0.07] text-amber-100",
      )}
      data-testid="analysis-status"
    >
      <div className="flex flex-wrap items-center gap-2">
        <span className="font-semibold uppercase tracking-wide">Analysis: {ANALYSIS_LABEL[analysis.status] ?? "Unknown"}</span>
        <span className="text-slate-400">
          {analysis.node_count} nodes · {analysis.relationship_count} relationships · {analysis.finding_ids.length} findings
        </span>
        <span className="ml-auto text-slate-500" title={formatTimestamp(analysis.analyzed_at)}>
          {formatRelative(analysis.analyzed_at)}
        </span>
      </div>
      {!complete && analysis.incomplete_reasons.length > 0 && (
        <div className="mt-1.5 flex items-start gap-1.5 text-amber-200">
          <CircleAlert className="mt-0.5 size-3.5 shrink-0" />
          <span>
            Incomplete evidence: <span className="font-mono text-[10px]">{analysis.incomplete_reasons.join(", ")}</span>. Conclusions are limited to
            the available evidence.
          </span>
        </div>
      )}
    </div>
  );
}

function RelatedViews({ detail }: { detail: ProvenanceNodeDetail }) {
  const node = detail.node;
  const trace = node.trace_id;
  const trafficId = detail.traffic[0]?.id;
  const links = [
    { href: `/provenance?trace_id=${encodeURIComponent(trace)}`, label: "Data flow graph", icon: Network },
    { href: `/graph?trace=${encodeURIComponent(trace)}`, label: "Execution graph", icon: Workflow },
    {
      href: trafficId ? `/traffic?traffic=${encodeURIComponent(trafficId)}` : `/traffic?agent=${encodeURIComponent(node.agent_id)}`,
      label: "Traffic inspector",
      icon: Activity,
    },
    { href: node.agent_id ? `/agents/detail?id=${encodeURIComponent(node.agent_id)}` : "/agents", label: "Agent details", icon: Bot },
    { href: "/agents/matrix", label: "Permission matrix", icon: LayoutGrid },
    { href: `/findings?trace_id=${encodeURIComponent(trace)}`, label: "Findings", icon: Bug },
    { href: "/audit", label: "Audit records", icon: LockKeyhole },
  ];
  return (
    <div className="flex flex-wrap gap-1.5" aria-label="Related views">
      {links.map(({ href, label, icon: Icon }) => (
        <Link
          key={label}
          href={href}
          className="inline-flex items-center gap-1.5 rounded-lg border border-border bg-[#080d14] px-2.5 py-1.5 text-[11px] font-medium text-slate-300 outline-none transition-colors hover:border-cyan-400/30 hover:text-cyan-100 focus-visible:ring-2 focus-visible:ring-ring/60"
        >
          <Icon className="size-3.5 text-slate-500" />
          {label}
          <ExternalLink className="size-3 opacity-50" />
        </Link>
      ))}
    </div>
  );
}

function ClassificationList({ detail }: { detail: ProvenanceNodeDetail }) {
  if (detail.classifications.length === 0) {
    return (
      <Notice tone="info" title="No classification record">
        No classification rule matched this node. Sensitivity and trust are shown as unknown. Caller-supplied classification labels are never
        trusted.
      </Notice>
    );
  }
  return (
    <div className="space-y-2">
      {detail.classifications.map((record) => (
        <div key={record.id} className="rounded-lg border border-border bg-[#080d14] p-3" data-testid={`classification-${record.kind}`}>
          <div className="flex flex-wrap items-center gap-2">
            <span className="text-[10px] font-semibold uppercase tracking-[0.14em] text-slate-500">{record.kind}</span>
            {record.kind === "sensitivity" ? <SensitivityBadge value={record.value} /> : <TrustBadge value={record.value} />}
            <ConfidenceBadge value={record.confidence} />
            <span className="ml-auto text-[10px] text-slate-500">{formatRelative(record.timestamp)}</span>
          </div>
          <dl className="mt-2.5 grid grid-cols-2 gap-x-3 gap-y-1.5 text-[11px]">
            <dt className="text-slate-500">Rule identifier</dt>
            <dd className="break-all text-right font-mono text-slate-300">{record.rule_id}</dd>
            <dt className="text-slate-500">Rule version</dt>
            <dd className="text-right font-mono text-slate-300">v{record.rule_version}</dd>
            <dt className="text-slate-500">Evidence source</dt>
            <dd className="break-all text-right font-mono text-slate-300">{record.evidence_source}</dd>
            <dt className="text-slate-500">Recorded</dt>
            <dd className="text-right text-slate-300" title={formatTimestamp(record.timestamp)}>
              {formatTimestamp(record.timestamp)}
            </dd>
          </dl>
        </div>
      ))}
      <p className="text-[10px] leading-relaxed text-slate-500">
        Classification records store the result, confidence, rule identifier, rule version, evidence source and timestamp. Raw field values are
        never persisted.
      </p>
    </div>
  );
}

function TrustTab({ detail }: { detail: ProvenanceNodeDetail }) {
  const trustRecords = detail.classifications.filter((record) => record.kind === "trust");
  const node = detail.node;
  return (
    <div className="space-y-3">
      <div className="rounded-lg border border-border bg-[#080d14] p-3">
        <div className="flex flex-wrap items-center gap-2">
          <TrustBadge value={node.trust} />
          <ConfidenceBadge value={node.confidence} />
          <SensitivityBadge value={node.sensitivity} className="ml-auto" />
        </div>
        <p className="mt-2 text-[11px] leading-relaxed text-slate-400">
          Trust and sensitivity are independent. A trusted tool can return untrusted content, and untrusted content can be classified public.
          Trust is assigned by deterministic rules, not by the calling agent.
        </p>
      </div>
      {trustRecords.length === 0 ? (
        <Notice tone="info" title="Trust is unknown">
          No trust rule matched this node. Unknown trust is not treated as trusted.
        </Notice>
      ) : (
        trustRecords.map((record) => (
          <div key={record.id} className="rounded-lg border border-border bg-[#080d14] p-3">
            <div className="flex flex-wrap items-center gap-2">
              <TrustBadge value={record.value} />
              <ConfidenceBadge value={record.confidence} />
            </div>
            <dl className="mt-2.5 grid grid-cols-2 gap-x-3 gap-y-1.5 text-[11px]">
              <dt className="text-slate-500">Rule</dt>
              <dd className="break-all text-right font-mono text-slate-300">{record.rule_id}</dd>
              <dt className="text-slate-500">Rule version</dt>
              <dd className="text-right font-mono text-slate-300">v{record.rule_version}</dd>
              <dt className="text-slate-500">Evidence source</dt>
              <dd className="break-all text-right font-mono text-slate-300">{record.evidence_source}</dd>
            </dl>
          </div>
        ))
      )}
      <div className="rounded-lg border border-border/70 bg-[#080d14] p-3 text-[11px] leading-relaxed text-slate-400">
        <div className="mb-1.5 font-semibold text-slate-300">Evidence confidence definitions</div>
        <ul className="space-y-1">
          <li>
            <span className="text-cyan-200">High</span> — direct proxy, gateway or backend observation, or an unambiguous classification rule.
          </li>
          <li>
            <span className="text-amber-200">Medium</span> — rule matched with lower specificity, or resolving conflicting rules.
          </li>
          <li>
            <span className="text-orange-200">Low</span> — correlation across observable records, unverified agent report, or inferred link.
          </li>
          <li>
            <span className="text-slate-300">Unknown</span> — no evidence available. Shown explicitly, never guessed.
          </li>
        </ul>
      </div>
    </div>
  );
}

function RelationshipsTab({
  detail,
  onSelectNode,
}: {
  detail: ProvenanceNodeDetail;
  onSelectNode: (id: string) => void;
}) {
  const neighbors = useMemo(() => new Map(detail.related_nodes.map((n) => [n.id, n])), [detail.related_nodes]);
  if (detail.relationships.length === 0) {
    return <EmptyState icon={Network} title="No relationships recorded" description="No provenance relationship touches this node in the analysed trace." />;
  }
  return (
    <div className="space-y-2">
      {detail.relationships.map((rel) => {
        const outgoing = rel.source_node_id === detail.node.id;
        const otherId = outgoing ? rel.destination_node_id : rel.source_node_id;
        const other = neighbors.get(otherId);
        const meta = other ? nodeTypeMeta(other.node_type) : null;
        return (
          <div key={rel.id} className="rounded-lg border border-border bg-[#080d14] p-3" data-testid="relationship-row">
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="rounded border border-border bg-[#0b121b] px-1.5 py-0.5 text-[10px] font-medium text-slate-300">
                {outgoing ? "outgoing" : "incoming"} · {relationshipLabel(rel.relationship_type)}
              </span>
              <EvidenceBadge value={rel.evidence_type} />
              <ConfidenceBadge value={rel.confidence} compact className="ml-auto" />
            </div>
            <button
              type="button"
              onClick={() => other && onSelectNode(other.id)}
              disabled={!other}
              className="mt-2 flex w-full cursor-pointer items-center gap-2 rounded-md border border-transparent px-1 py-1 text-left text-xs text-slate-200 outline-none transition-colors hover:border-border hover:bg-white/[0.03] focus-visible:ring-2 focus-visible:ring-ring/60 disabled:cursor-default"
            >
              {other ? (
                <>
                  <span className="flex size-6 shrink-0 items-center justify-center rounded-md border" style={{ borderColor: `${meta?.color}55`, color: meta?.color, backgroundColor: meta?.background }}>
                    {meta ? <meta.icon className="size-3.5" /> : <Network className="size-3.5" />}
                  </span>
                  <span className="min-w-0">
                    <span className="block truncate font-medium">{provenanceNodeTitle(other)}</span>
                    <span className="block text-[10px] text-slate-500">{meta?.label ?? other.node_type} · select node</span>
                  </span>
                </>
              ) : (
                <span className="font-mono text-[10px] text-slate-500">node {otherId}</span>
              )}
            </button>
            <p className="mt-2 text-[11px] leading-relaxed text-slate-300">{rel.explanation}</p>
            <div className="mt-1.5 text-[10px] text-slate-500" title={formatTimestamp(rel.timestamp)}>
              {evidenceMeta(rel.evidence_type).label} · {formatTimestamp(rel.timestamp)}
            </div>
          </div>
        );
      })}
    </div>
  );
}

function PolicyTab({ detail }: { detail: ProvenanceNodeDetail }) {
  const meta = (detail.node.metadata ?? {}) as Record<string, unknown>;
  const metadataDisposition = typeof meta.disposition === "string" ? meta.disposition : "";
  const approvalStatus = typeof meta.status === "string" && detail.node.node_type === "approval" ? meta.status : "";
  return (
    <div className="space-y-3">
      {detail.decisions.length === 0 ? (
        <Notice tone="info" title="No policy decision recorded">
          {detail.node.node_type === "policy"
            ? "The policy node has no linked decision record. The trace is marked incomplete when a policy decision is required."
            : "No deterministic policy decision is linked to this node."}
        </Notice>
      ) : (
        detail.decisions.map((d) => (
          <div key={d.id} className="rounded-lg border border-border bg-[#080d14] p-3" data-testid="decision-row">
            <div className="flex flex-wrap items-center gap-2">
              <DecisionBadge item={d} />
              <RiskBadge risk={d.risk} />
              {d.observed_only && (
                <span className="rounded border border-amber-500/25 bg-amber-500/10 px-1.5 py-0.5 text-[9px] font-semibold uppercase tracking-wide text-amber-200">
                  Observed only
                </span>
              )}
              <span className="ml-auto text-[10px] text-slate-500" title={formatTimestamp(d.timestamp)}>
                {formatRelative(d.timestamp)}
              </span>
            </div>
            <div className="mt-2 text-xs font-medium text-slate-200">{d.tool_name || "Unknown tool"}</div>
            <dl className="mt-2 grid grid-cols-2 gap-x-3 gap-y-1.5 text-[11px]">
              <dt className="text-slate-500">Effect / action</dt>
              <dd className="text-right font-mono text-slate-300">
                {d.effect || "unknown"} / {d.action || "unknown"}
              </dd>
              <dt className="text-slate-500">Disposition</dt>
              <dd className="text-right font-mono text-slate-300">{d.disposition || "unknown"}</dd>
              <dt className="text-slate-500">Reason code</dt>
              <dd className="text-right font-mono text-slate-300">{d.reason_code || "unknown"}</dd>
              <dt className="text-slate-500">Rule</dt>
              <dd className="text-right font-mono text-slate-300">{d.rule || "—"}</dd>
              <dt className="text-slate-500">Mode</dt>
              <dd className="text-right font-mono text-slate-300">{d.mode || "—"}</dd>
            </dl>
            {d.explanation && <p className="mt-2 text-[11px] leading-relaxed text-slate-400">{d.explanation}</p>}
          </div>
        ))
      )}
      {approvalStatus && (
        <MetaTile label="Approval state">
          <span className="capitalize">{approvalStatus}</span>
          {typeof meta.invalidated === "boolean" && meta.invalidated && (
            <span className="ml-2 rounded border border-amber-500/30 bg-amber-500/10 px-1.5 py-0.5 text-[9px] font-semibold uppercase tracking-wide text-amber-200">
              Invalidated
            </span>
          )}
        </MetaTile>
      )}
      {metadataDisposition && (
        <MetaTile label="Operation disposition">
          <span className="font-mono">{actionStateLabel(metadataDisposition)}</span>
        </MetaTile>
      )}
    </div>
  );
}

function FindingRow({ finding }: { finding: Finding }) {
  return (
    <div className="rounded-lg border border-border bg-[#080d14] p-3" data-testid="inspector-finding">
      <div className="flex flex-wrap items-center gap-1.5">
        <SeverityBadge severity={finding.severity} />
        <FindingStatusBadge status={finding.status} />
        <ConfidenceBadge value={finding.confidence} compact className="ml-auto" />
      </div>
      <div className="mt-2 text-xs font-semibold leading-snug text-slate-100">{finding.title}</div>
      <div className="mt-1 font-mono text-[10px] text-slate-500">
        {finding.category} · {finding.id}
      </div>
      {finding.description && <p className="mt-2 text-[11px] leading-relaxed text-slate-400">{finding.description}</p>}
      <dl className="mt-2 space-y-1.5 text-[11px] leading-relaxed">
        <div>
          <dt className="text-slate-500">Expected policy behaviour</dt>
          <dd className="text-slate-300">{finding.expected_behavior || "Not recorded."}</dd>
        </div>
        <div>
          <dt className="text-slate-500">Observed behaviour</dt>
          <dd className="text-slate-300">{finding.observed_behavior || "Not recorded."}</dd>
        </div>
        <div>
          <dt className="text-slate-500">Recommended remediation</dt>
          <dd className="text-slate-300">{finding.remediation || "Not recorded."}</dd>
        </div>
      </dl>
      <div className="mt-2.5 flex flex-wrap gap-1.5">
        <Button variant="outline" size="sm" asChild>
          <Link href={`/findings?finding=${encodeURIComponent(finding.id)}`}>
            <Bug />
            Open finding
          </Link>
        </Button>
        {finding.trace_id && (
          <Button variant="ghost" size="sm" asChild>
            <Link href={`/graph?trace=${encodeURIComponent(finding.trace_id)}`}>
              <Workflow />
              Execution graph
            </Link>
          </Button>
        )}
      </div>
    </div>
  );
}

function FindingsTab({ detail }: { detail: ProvenanceNodeDetail }) {
  if (detail.findings.length === 0) {
    return (
      <EmptyState
        icon={Bug}
        title="No related findings"
        description="Defensive provenance analysis generated no finding that references this node."
      />
    );
  }
  return (
    <div className="space-y-2">
      {detail.findings.map((finding) => (
        <FindingRow key={finding.id} finding={finding} />
      ))}
    </div>
  );
}

function TrafficTab({ detail }: { detail: ProvenanceNodeDetail }) {
  if (detail.traffic.length === 0) {
    const hasTrafficEvidence = detail.evidence.some((ev) => ev.ref_type === "traffic");
    return hasTrafficEvidence ? (
      <EmptyState
        icon={Activity}
        title="Source traffic unavailable"
        description="The referenced traffic record is no longer stored. It may have passed the traffic retention window. Provenance metadata and findings remain, but raw payloads are not available."
      />
    ) : (
      <EmptyState
        icon={Activity}
        title="No linked traffic"
        description="This node comes from an event or agent report without a linked proxy traffic record."
      />
    );
  }
  return (
    <div className="space-y-3">
      <Notice tone="info" title="Sanitised evidence only">
        These are stored traffic records after redaction. Raw sensitive values are not included in provenance or this view.
      </Notice>
      {detail.traffic.map((tr) => (
        <div key={tr.id} className="rounded-lg border border-border bg-[#080d14] p-3" data-testid="inspector-traffic">
          <div className="flex flex-wrap items-center gap-1.5">
            <DecisionBadge item={tr} />
            <RiskBadge risk={tr.risk} />
            <span className="ml-auto font-mono text-[10px] text-slate-500">{formatTimestamp(tr.timestamp)}</span>
          </div>
          <div className="mt-2 flex flex-wrap items-center gap-x-2 gap-y-1 text-xs text-slate-200">
            <span className="font-medium">{tr.tool_name || tr.method}</span>
            <span className="text-slate-500">·</span>
            <span className="font-mono text-[10px] text-slate-500">{tr.id}</span>
          </div>
          <div className="mt-2 space-y-2">
            <div>
              <div className="mb-1 text-[10px] font-semibold uppercase tracking-wider text-slate-500">Sanitised request</div>
              <JsonViewer value={tr.request_json} maxHeight={180} emptyLabel="No request payload stored." />
            </div>
            <div>
              <div className="mb-1 text-[10px] font-semibold uppercase tracking-wider text-slate-500">Sanitised response</div>
              <JsonViewer value={tr.response_json} maxHeight={180} emptyLabel="No response payload stored." />
            </div>
          </div>
          <div className="mt-2.5 flex flex-wrap gap-1.5">
            <Button variant="outline" size="sm" asChild>
              <Link href={`/traffic?traffic=${encodeURIComponent(tr.id)}`}>
                <Activity />
                Open traffic inspector
              </Link>
            </Button>
            <Button variant="ghost" size="sm" asChild>
              <Link href={`/graph?trace=${encodeURIComponent(tr.trace_id)}`}>
                <Workflow />
                Execution graph
              </Link>
            </Button>
          </div>
        </div>
      ))}
    </div>
  );
}

function OverviewTab({
  detail,
  analysis,
  reanalyzing,
  onReanalyze,
}: {
  detail: ProvenanceNodeDetail;
  analysis?: ProvenanceAnalysis | null;
  reanalyzing: boolean;
  onReanalyze: () => void;
}) {
  const node = detail.node;
  const meta = nodeTypeMeta(node.node_type);
  const rawMetadata = Object.keys(node.metadata ?? {}).length > 0 ? node.metadata : null;
  return (
    <div className="space-y-3">
      <div className="rounded-lg border border-border bg-[#080d14] p-3">
        <div className="text-[10px] font-semibold uppercase tracking-[0.14em] text-slate-500">What this node is</div>
        <p className="mt-1.5 text-[11px] leading-relaxed text-slate-400">{meta.description}</p>
        <div className="mt-2.5">
          <AnalysisBanner analysis={analysis} />
        </div>
        {node.trace_id && (
          <div className="mt-2 flex justify-end">
            <Button variant="outline" size="sm" onClick={onReanalyze} disabled={reanalyzing} aria-label="Re-analyze trace">
              {reanalyzing ? <Spinner /> : <RotateCcw />}
              Re-analyze trace
            </Button>
          </div>
        )}
      </div>

      <div className="grid grid-cols-2 gap-2">
        <MetaTile label="Node type">
          <span className="capitalize">{meta.label}</span>
        </MetaTile>
        <MetaTile label="Evidence confidence">
          <ConfidenceBadge value={node.confidence} />
        </MetaTile>
        <MetaTile label="Sensitivity">
          <SensitivityBadge value={node.sensitivity} />
        </MetaTile>
        <MetaTile label="Trust">
          <TrustBadge value={node.trust} />
        </MetaTile>
        <MetaTile label="Agent">
          {node.agent_id ? (
            <Link className="text-cyan-300 hover:underline" href={`/agents/detail?id=${encodeURIComponent(node.agent_id)}`}>
              {node.agent_id}
            </Link>
          ) : (
            <span className="text-slate-500">Unknown</span>
          )}
        </MetaTile>
        <MetaTile label="Session">
          <span className="font-mono text-[11px]">{node.session_id || "Unknown"}</span>
        </MetaTile>
        <MetaTile label="Trace" className="col-span-2">
          {node.trace_id ? (
            <Link className="break-all font-mono text-[11px] text-cyan-300 hover:underline" href={`/graph?trace=${encodeURIComponent(node.trace_id)}`}>
              {node.trace_id}
            </Link>
          ) : (
            <span className="text-slate-500">Unknown</span>
          )}
        </MetaTile>
        <MetaTile label="Source identifier">
          <span className="break-all font-mono text-[11px]">{node.source_id || "—"}</span>
        </MetaTile>
        <MetaTile label="Destination identifier">
          <span className="break-all font-mono text-[11px]">{node.destination_id || "Unknown"}</span>
        </MetaTile>
        <MetaTile label="Timestamp">
          <span title={formatTimestamp(node.timestamp)}>{formatTimestamp(node.timestamp)}</span>
        </MetaTile>
        <MetaTile label="Event identifier">
          <span className="break-all font-mono text-[10px]">{node.event_id || "—"}</span>
        </MetaTile>
      </div>

      <div>
        <div className="mb-1.5 flex items-center gap-1.5 text-[10px] font-medium uppercase tracking-[0.12em] text-slate-500">
          <LockKeyhole className="size-3" />
          Sanitised metadata
        </div>
        <JsonViewer value={rawMetadata ?? {}} maxHeight={220} emptyLabel="No sanitised metadata recorded." />
      </div>

      <div>
        <div className="mb-1.5 text-[10px] font-medium uppercase tracking-[0.12em] text-slate-500">Related views</div>
        <RelatedViews detail={detail} />
      </div>
      <p className="text-[10px] leading-relaxed text-slate-500">
        Node ID <span className="font-mono">{node.id}</span>. Identifiers are stable hashes derived from the trace, node type and source. Provenance
        explains observable evidence only; it does not claim private model reasoning.
      </p>
    </div>
  );
}

function Inspector({
  detail,
  loading,
  error,
  retry,
  analysis,
  reanalyzing,
  onReanalyze,
  onClose,
  onSelectNode,
}: {
  detail: ProvenanceNodeDetail | null;
  loading: boolean;
  error: string | null;
  retry: () => void;
  analysis?: ProvenanceAnalysis | null;
  reanalyzing: boolean;
  onReanalyze: () => void;
  onClose: () => void;
  onSelectNode: (id: string) => void;
}) {
  const [tab, setTab] = useState("overview");
  useEffect(() => {
    setTab("overview");
  }, [detail?.node.id]);

  if (loading && !detail) {
    return (
      <Card className="xl:sticky xl:top-4" data-testid="evidence-inspector">
        <CardHeader>
          <CardTitle className="text-sm">Evidence inspector</CardTitle>
          <CardDescription>Loading node evidence…</CardDescription>
        </CardHeader>
        <CardContent className="space-y-3">
          <Skeleton className="h-20 w-full" />
          <Skeleton className="h-32 w-full" />
          <Skeleton className="h-24 w-full" />
        </CardContent>
      </Card>
    );
  }
  if (error) {
    return (
      <Card className="xl:sticky xl:top-4" data-testid="evidence-inspector">
        <CardHeader>
          <CardTitle className="text-sm">Evidence inspector</CardTitle>
        </CardHeader>
        <CardContent>
          <ErrorBanner message={error} title="Could not load node evidence" onRetry={retry} />
        </CardContent>
      </Card>
    );
  }
  if (!detail) {
    return (
      <Card className="xl:sticky xl:top-4" data-testid="evidence-inspector">
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-sm">
            <Info className="size-4 text-cyan-300" />
            Evidence inspector
          </CardTitle>
          <CardDescription>Select a node in the data flow graph to inspect its evidence, classification and relationships.</CardDescription>
        </CardHeader>
        <CardContent>
          <EmptyState
            icon={Network}
            title="No node selected"
            description="Every explanation in the inspector links back to sanitised traffic, events, decisions and findings."
          />
        </CardContent>
      </Card>
    );
  }

  const node = detail.node;
  const meta = nodeTypeMeta(node.node_type);
  const title = provenanceNodeTitle(node);
  const Icon = meta.icon;
  return (
    <Card className="flex max-h-none flex-col xl:sticky xl:top-4 xl:max-h-[calc(100vh-2rem)] xl:overflow-hidden" data-testid="evidence-inspector">
      <CardHeader className="shrink-0 gap-2 border-b border-border/70">
        <div className="flex items-start gap-3">
          <span
            className="flex size-9 shrink-0 items-center justify-center rounded-lg border"
            style={{ borderColor: `${meta.color}55`, backgroundColor: meta.background, color: meta.color }}
          >
            <Icon className="size-4" />
          </span>
          <div className="min-w-0 flex-1">
            <div className="text-[9px] font-semibold uppercase tracking-[0.16em]" style={{ color: meta.color }}>
              {meta.label}
            </div>
            <CardTitle className="mt-0.5 break-words text-sm leading-snug" data-testid="inspector-title">
              {title}
            </CardTitle>
            <CardDescription className="mt-0.5 text-[11px]">{provenanceNodeSubtitle(node)}</CardDescription>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close evidence inspector"
            className="-mr-1 -mt-1 flex size-7 shrink-0 cursor-pointer items-center justify-center rounded-md text-slate-500 outline-none transition-colors hover:bg-white/5 hover:text-slate-200 focus-visible:ring-2 focus-visible:ring-ring/60"
          >
            <X className="size-4" />
          </button>
        </div>
        <div className="flex flex-wrap items-center gap-1.5 pt-1">
          <SensitivityBadge value={node.sensitivity} />
          <TrustBadge value={node.trust} />
          <ConfidenceBadge value={node.confidence} />
        </div>
      </CardHeader>
      <div className="min-h-0 flex-1 overflow-y-auto p-4">
        <Tabs value={tab} onValueChange={setTab}>
          <TabsList className="w-full justify-start" aria-label="Evidence inspector sections">
            <TabsTrigger value="overview">Overview</TabsTrigger>
            <TabsTrigger value="classification">Classification</TabsTrigger>
            <TabsTrigger value="trust">Trust</TabsTrigger>
            <TabsTrigger value="relationships">Relationships</TabsTrigger>
            <TabsTrigger value="policy">Policy decisions</TabsTrigger>
            <TabsTrigger value="findings">Related findings</TabsTrigger>
            <TabsTrigger value="traffic">Traffic</TabsTrigger>
            <TabsTrigger value="timeline">Timeline</TabsTrigger>
          </TabsList>
          <TabsContent value="overview">
            <OverviewTab detail={detail} analysis={analysis ?? detail.analysis} reanalyzing={reanalyzing} onReanalyze={onReanalyze} />
          </TabsContent>
          <TabsContent value="classification">
            <ClassificationList detail={detail} />
          </TabsContent>
          <TabsContent value="trust">
            <TrustTab detail={detail} />
          </TabsContent>
          <TabsContent value="relationships">
            <RelationshipsTab detail={detail} onSelectNode={onSelectNode} />
          </TabsContent>
          <TabsContent value="policy">
            <PolicyTab detail={detail} />
          </TabsContent>
          <TabsContent value="findings">
            <FindingsTab detail={detail} />
          </TabsContent>
          <TabsContent value="traffic">
            <TrafficTab detail={detail} />
          </TabsContent>
          <TabsContent value="timeline">
            {detail.events.length === 0 ? (
              <EmptyState icon={Clock3} title="No events recorded" description="No sanitised execution events are linked to this node." />
            ) : (
              <EventTimeline events={detail.events} selectedId={detail.events[0]?.id} dense />
            )}
          </TabsContent>
        </Tabs>
      </div>
    </Card>
  );
}

function Legend() {
  return (
    <Card data-testid="provenance-legend">
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-sm">
          <Info className="size-4 text-cyan-300" />
          Evidence legend
        </CardTitle>
        <CardDescription>
          Colour, icon and line style show what AgentScope observed, what an agent reported, what is correlated, and what is only inferred.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        <div>
          <div className="mb-2 text-[10px] font-semibold uppercase tracking-[0.14em] text-slate-500">Connections</div>
          <div className="grid gap-2 sm:grid-cols-2 xl:grid-cols-4">
            {EVIDENCE_ORDER.map((type) => {
              const m = evidenceMeta(type);
              return (
                <div key={type} className="rounded-lg border border-border/70 bg-[#080d14] p-2.5">
                  <div className="flex items-center gap-2">
                    <svg width="36" height="8" viewBox="0 0 36 8" aria-hidden="true">
                      <line
                        x1="1"
                        y1="4"
                        x2="35"
                        y2="4"
                        stroke={m.color}
                        strokeWidth="2"
                        strokeDasharray={m.dash ?? undefined}
                        strokeLinecap="round"
                      />
                    </svg>
                    <span className="text-[11px] font-medium" style={{ color: m.color }}>
                      {m.label}
                    </span>
                  </div>
                  <p className="mt-1 text-[10px] leading-relaxed text-slate-500">{m.description}</p>
                </div>
              );
            })}
          </div>
        </div>
        <div>
          <div className="mb-2 text-[10px] font-semibold uppercase tracking-[0.14em] text-slate-500">Node types</div>
          <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
            {Object.entries(NODE_TYPE_META).map(([type, m]) => (
              <div key={type} className="flex items-start gap-2 rounded-lg border border-border/70 bg-[#080d14] p-2">
                <span
                  className="flex size-6 shrink-0 items-center justify-center rounded-md border"
                  style={{ borderColor: `${m.color}55`, backgroundColor: m.background, color: m.color }}
                >
                  <m.icon className="size-3.5" />
                </span>
                <div className="min-w-0">
                  <div className="text-[11px] font-medium" style={{ color: m.color }}>
                    {m.label}
                  </div>
                  <div className="text-[10px] leading-snug text-slate-500">{m.description}</div>
                </div>
              </div>
            ))}
          </div>
        </div>
        <div className="grid gap-2 sm:grid-cols-2">
          <div className="rounded-lg border border-border/70 bg-[#080d14] p-2.5">
            <div className="mb-1.5 text-[10px] font-semibold uppercase tracking-[0.14em] text-slate-500">Sensitivity colours</div>
            <div className="flex flex-wrap gap-1.5">
              {SENSITIVITY_OPTIONS.filter((s) => s !== "all").map((s) => (
                <SensitivityBadge key={s} value={s} compact />
              ))}
            </div>
          </div>
          <div className="rounded-lg border border-border/70 bg-[#080d14] p-2.5">
            <div className="mb-1.5 text-[10px] font-semibold uppercase tracking-[0.14em] text-slate-500">Trust colours</div>
            <div className="flex flex-wrap gap-1.5">
              {TRUST_OPTIONS.filter((s) => s !== "all").map((s) => (
                <TrustBadge key={s} value={s} compact />
              ))}
            </div>
          </div>
        </div>
        <p className="text-[10px] leading-relaxed text-slate-500">
          Solid connections are directly observed by the proxy, gateway or backend. Dashed connections are agent reports or correlations. Dotted
          connections are inferences. Correlated and inferred edges never mean confirmed information transfer, and temporal proximity alone is not
          treated as transfer. AgentScope never claims knowledge of private model reasoning. Missing evidence is labelled unknown. Only sanitised
          metadata is stored.
        </p>
      </CardContent>
    </Card>
  );
}

export default function ProvenancePage() {
  const [traceParam, setTraceParam] = useUrlParam("trace_id");
  const [draft, setDraft] = useState<Filters>(EMPTY_FILTERS);
  const [applied, setApplied] = useState<Filters>(EMPTY_FILTERS);
  const [highlightFindings, setHighlightFindings] = useState(true);
  const [expandedIds, setExpandedIds] = useState<Set<string>>(new Set());
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);
  const [focusRequest, setFocusRequest] = useState(0);
  const [detailNonce, setDetailNonce] = useState(0);
  const [reanalyzing, setReanalyzing] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);

  const query = useMemo(() => buildQuery(applied), [applied]);
  const queryKey = useMemo(() => JSON.stringify(query), [query]);
  const { data, error, loading, refreshing, reload, retry } = useLoader(
    (signal) => api.provenanceGraph(query, signal),
    [queryKey],
    { intervalMs: 30000 },
  );
  useLiveRefresh(
    reload,
    ["traffic.created", "decision.created", "approval.updated", "finding.created", "finding.updated", "provenance.updated", "lab.completed"],
    1200,
  );

  useEffect(() => {
    // Keep the trace filter in sync with the URL in both directions (including a
    // cleared parameter), and drop selection/expansion from the previous trace.
    setDraft((prev) => (prev.trace === traceParam ? prev : { ...prev, trace: traceParam }));
    setApplied((prev) => (prev.trace === traceParam ? prev : { ...prev, trace: traceParam }));
    setSelectedNodeId(null);
    setExpandedIds(new Set());
  }, [traceParam]);

  const detailState = useLoader(
    (signal) => (selectedNodeId ? api.provenanceNode(selectedNodeId, signal) : Promise.resolve(null)),
    [selectedNodeId, detailNonce],
  );

  const nodes = data?.nodes ?? [];
  const relationships = data?.relationships ?? [];
  const analyses = data?.analyses ?? [];
  const selectedAnalysis = useMemo(() => {
    if (!traceParam) return null;
    return analyses.find((a) => a.trace_id === traceParam) ?? null;
  }, [analyses, traceParam]);

  const applyFilters = (event?: FormEvent) => {
    event?.preventDefault();
    setActionError(null);
    const next = { ...draft, trace: draft.trace.trim() };
    setDraft(next);
    setApplied(next);
    setTraceParam(next.trace);
    setExpandedIds(new Set());
    setSelectedNodeId(null);
  };

  const resetFilters = () => {
    setDraft(EMPTY_FILTERS);
    setApplied(EMPTY_FILTERS);
    setTraceParam("");
    setActionError(null);
    setExpandedIds(new Set());
    setSelectedNodeId(null);
  };

  const toggleExpanded = useCallback((id: string) => {
    setExpandedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }, []);

  const selectNode = useCallback((id: string) => {
    setSelectedNodeId(id);
    setActionError(null);
  }, []);

  const expandAll = () => setExpandedIds(new Set(nodes.map((n) => n.id)));
  const collapseAll = () => setExpandedIds(new Set());

  const reanalyzeTrace = async () => {
    const trace = applied.trace.trim() || selectedAnalysis?.trace_id || detailState.data?.node.trace_id;
    if (!trace) {
      setActionError("Open a node or apply a trace filter before re-analyzing.");
      return;
    }
    setReanalyzing(true);
    setActionError(null);
    try {
      await api.reanalyzeProvenance(trace);
      reload();
      if (selectedNodeId) setDetailNonce((n) => n + 1);
    } catch (err) {
      setActionError(errorMessage(err));
    } finally {
      setReanalyzing(false);
    }
  };

  const filtersActive = useMemo(
    () =>
      Boolean(
        applied.trace ||
          applied.agent ||
          applied.session ||
          applied.q ||
          applied.findingsOnly ||
          applied.nodeType !== "all" ||
          applied.sensitivity !== "all" ||
          applied.trust !== "all" ||
          applied.confidence !== "all" ||
          applied.timeRange !== "all",
      ),
    [applied],
  );

  const nodeTypesPresent = useMemo(() => {
    const counts = new Map<string, number>();
    for (const node of nodes) counts.set(node.node_type, (counts.get(node.node_type) ?? 0) + 1);
    return counts;
  }, [nodes]);

  return (
    <div>
      <PageHeader
        kicker="Data flow intelligence"
        icon={Network}
        title="Data Flow"
        description="Trace the observable movement of information between agents, tools, resources, memory, policies, approvals, destinations and findings. Every relationship shows its evidence type and confidence; unknown evidence stays unknown."
        actions={
          <>
            <Button variant="outline" size="sm" onClick={reload} disabled={refreshing || loading} aria-label="Refresh data flow graph">
              <RefreshCw className={refreshing ? "animate-spin" : ""} />
              Refresh
            </Button>
            <Button variant="outline" size="sm" onClick={() => setFocusRequest((n) => n + 1)} aria-label="Fit graph to screen">
              <Maximize2 />
              Fit to screen
            </Button>
            <Button variant="secondary" size="sm" onClick={expandAll} disabled={nodes.length === 0} aria-label="Expand all nodes">
              <ChevronsUpDown />
              Expand all
            </Button>
            <Button variant="secondary" size="sm" onClick={collapseAll} disabled={expandedIds.size === 0} aria-label="Collapse all nodes">
              <ChevronsDownUp />
              Collapse all
            </Button>
            <Button size="sm" onClick={() => void reanalyzeTrace()} disabled={reanalyzing} aria-label="Re-analyze trace">
              {reanalyzing ? <Spinner /> : <RotateCcw />}
              Re-analyze trace
            </Button>
          </>
        }
      />

      {actionError && <ErrorBanner message={actionError} title="Provenance action failed" className="mb-5" />}

      <Card className="mb-4">
        <CardContent className="p-4">
          <form onSubmit={applyFilters} className="space-y-3" aria-label="Provenance filters">
            <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4 xl:grid-cols-6">
              <div className="min-w-0">
                <label htmlFor="prov-search" className="mb-1 block text-[10px] font-medium uppercase tracking-[0.12em] text-slate-500">
                  Search
                </label>
                <Input
                  id="prov-search"
                  value={draft.q}
                  onChange={(e) => setDraft({ ...draft, q: e.target.value })}
                  placeholder="Tool, destination, finding…"
                  className="h-9"
                />
              </div>
              <div className="min-w-0">
                <label htmlFor="prov-trace" className="mb-1 block text-[10px] font-medium uppercase tracking-[0.12em] text-slate-500">
                  Trace ID
                </label>
                <Input
                  id="prov-trace"
                  value={draft.trace}
                  onChange={(e) => setDraft({ ...draft, trace: e.target.value })}
                  placeholder="trace-…"
                  className="h-9 font-mono text-xs"
                />
              </div>
              <div className="min-w-0">
                <label htmlFor="prov-agent" className="mb-1 block text-[10px] font-medium uppercase tracking-[0.12em] text-slate-500">
                  Agent
                </label>
                <Input
                  id="prov-agent"
                  value={draft.agent}
                  onChange={(e) => setDraft({ ...draft, agent: e.target.value })}
                  placeholder="agent-id"
                  className="h-9"
                />
              </div>
              <div className="min-w-0">
                <label htmlFor="prov-session" className="mb-1 block text-[10px] font-medium uppercase tracking-[0.12em] text-slate-500">
                  Session
                </label>
                <Input
                  id="prov-session"
                  value={draft.session}
                  onChange={(e) => setDraft({ ...draft, session: e.target.value })}
                  placeholder="session-id"
                  className="h-9"
                />
              </div>
              <FilterSelect
                label="Sensitivity"
                value={draft.sensitivity}
                onChange={(value) => setDraft({ ...draft, sensitivity: value })}
                options={SENSITIVITY_OPTIONS}
                labels={{ all: "All sensitivities", unknown: "Unknown sensitivity" }}
              />
              <FilterSelect
                label="Trust"
                value={draft.trust}
                onChange={(value) => setDraft({ ...draft, trust: value })}
                options={TRUST_OPTIONS}
                labels={{ all: "All trust levels", mixed: "Mixed trust", unknown: "Unknown trust" }}
              />
              <FilterSelect
                label="Confidence"
                value={draft.confidence}
                onChange={(value) => setDraft({ ...draft, confidence: value })}
                options={CONFIDENCE_OPTIONS}
                labels={{ all: "All confidence levels", high: "High confidence", medium: "Medium confidence", low: "Low confidence", unknown: "Unknown confidence" }}
              />
              <FilterSelect
                label="Node type"
                value={draft.nodeType}
                onChange={(value) => setDraft({ ...draft, nodeType: value })}
                options={NODE_TYPE_OPTIONS}
                labels={{ all: "All node types", external_content: "External content", finding: "Security finding" }}
              />
              <FilterSelect
                label="Time range"
                value={draft.timeRange}
                onChange={(value) => setDraft({ ...draft, timeRange: value })}
                options={TIME_OPTIONS.map((t) => t.value)}
                labels={Object.fromEntries(TIME_OPTIONS.map((t) => [t.value, t.label]))}
              />
              <div className="flex items-end gap-2">
                <Button type="submit" size="sm" className="h-9 flex-1">
                  <Search />
                  Apply filters
                </Button>
                <Button type="button" variant="outline" size="sm" className="h-9" onClick={resetFilters} aria-label="Reset filters">
                  <FilterX />
                  Reset
                </Button>
              </div>
            </div>
            <div className="flex flex-wrap items-center gap-x-5 gap-y-2">
              <label className="inline-flex cursor-pointer items-center gap-2 text-xs text-slate-300">
                <input
                  type="checkbox"
                  checked={draft.findingsOnly}
                  onChange={(e) => setDraft({ ...draft, findingsOnly: e.target.checked })}
                  className="size-3.5 accent-cyan-400"
                />
                Findings only
              </label>
              <label className="inline-flex cursor-pointer items-center gap-2 text-xs text-slate-300">
                <input
                  type="checkbox"
                  checked={highlightFindings}
                  onChange={(e) => setHighlightFindings(e.target.checked)}
                  className="size-3.5 accent-cyan-400"
                />
                Highlight findings
              </label>
              <span className="text-[11px] text-slate-500">
                {data
                  ? `${data.page.total_nodes} node${data.page.total_nodes === 1 ? "" : "s"} · ${relationships.length} relationship${
                      relationships.length === 1 ? "" : "s"
                    } · ${analyses.length} analys${analyses.length === 1 ? "is" : "es"}`
                  : "Loading provenance…"}
                {data?.truncated ? " · results are truncated; narrow the filters" : ""}
              </span>
              {refreshing && <span className="text-[11px] text-cyan-300/80">Refreshing…</span>}
            </div>
          </form>
        </CardContent>
      </Card>

      {error && <ErrorBanner message={error} onRetry={retry} className="mb-4" title={data ? "Data flow refresh failed" : "Could not load the data flow graph"} />}

      <div className="grid gap-4 xl:grid-cols-[minmax(0,1fr)_430px]">
        <div className="min-w-0 space-y-4">
          <Card className="overflow-hidden">
            <CardHeader className="gap-2 border-b border-border/70">
              <div className="flex flex-wrap items-start justify-between gap-2">
                <div>
                  <CardTitle className="flex items-center gap-2 text-sm">
                    <Network className="size-4 text-cyan-300" />
                    Observable data flow
                  </CardTitle>
                  <CardDescription className="mt-1">
                    Zoom with the controls, pan by scrolling, fit to screen, or select a node to open its evidence. Use the card chevron to expand sanitised metadata.
                  </CardDescription>
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {Array.from(nodeTypesPresent.entries()).map(([type, count]) => {
                    const m = nodeTypeMeta(type);
                    return (
                      <span
                        key={type}
                        className="inline-flex items-center gap-1.5 rounded-md border border-border bg-[#080d14] px-2 py-1 text-[10px] text-slate-300"
                        title={m.label}
                      >
                        <span className="size-1.5 rounded-full" style={{ backgroundColor: m.color }} />
                        {m.label} <span className="font-mono text-slate-400">{count}</span>
                      </span>
                    );
                  })}
                </div>
              </div>
              {applied.trace.trim() && <AnalysisBanner analysis={selectedAnalysis} />}
            </CardHeader>
            <CardContent className="p-0">
              {loading && !data ? (
                <div className="flex h-[660px] items-center justify-center gap-2 text-xs text-slate-400">
                  <Spinner className="size-4 text-cyan-300" />
                  Loading data flow graph…
                </div>
              ) : nodes.length === 0 ? (
                <div className="flex h-[660px] items-center justify-center p-6">
                  {filtersActive ? (
                    <EmptyState
                      icon={FilterX}
                      title="No data flow nodes match these filters"
                      description="Clear one or more filters to see more of the observed data flow. Missing evidence stays unknown rather than being filled in."
                      action={
                        <Button variant="outline" size="sm" onClick={resetFilters}>
                          <FilterX />
                          Reset filters
                        </Button>
                      }
                    />
                  ) : (
                    <EmptyState
                      icon={Network}
                      title="No provenance data yet"
                      description="Run traffic through the proxy or HTTP gateway, or run the validation lab. Provenance analysis is recorded for observed traffic and events when it is enabled in the backend configuration."
                      action={
                        <Button variant="secondary" size="sm" asChild>
                          <Link href="/lab">
                            <ShieldAlert />
                            Open validation lab
                          </Link>
                        </Button>
                      }
                    />
                  )}
                </div>
              ) : (
                <DataFlowGraph
                  nodes={nodes}
                  relationships={relationships}
                  expandedIds={expandedIds}
                  selectedNodeId={selectedNodeId}
                  onToggle={toggleExpanded}
                  onSelect={selectNode}
                  highlightFindings={highlightFindings}
                  focusRequest={focusRequest}
                />
              )}
            </CardContent>
          </Card>

          <Legend />
        </div>

        <div className="min-w-0">
          <Inspector
            detail={detailState.data}
            loading={detailState.loading}
            error={detailState.error}
            retry={detailState.retry}
            analysis={detailState.data?.analysis ?? (detailState.data ? selectedAnalysis : null)}
            reanalyzing={reanalyzing}
            onReanalyze={() => void reanalyzeTrace()}
            onClose={() => setSelectedNodeId(null)}
            onSelectNode={selectNode}
          />
        </div>
      </div>
    </div>
  );
}
