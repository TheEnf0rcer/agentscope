"use client";

import { useEffect, useMemo, useState, type FormEvent, type ReactNode } from "react";
import {
  Ban,
  Braces,
  Check,
  Code2,
  Database,
  Eye,
  FileJson,
  Gauge,
  Globe,
  History,
  ListChecks,
  RefreshCw,
  RotateCcw,
  Scale,
  ShieldAlert,
  ShieldCheck,
  ShieldOff,
  SlidersHorizontal,
  Sparkles,
  UserCheck,
  Users,
  Wallet,
  type LucideIcon,
} from "lucide-react";
import { DecisionBadge, RiskBadge } from "@/components/badges";
import { JsonViewer } from "@/components/json-viewer";
import { PageHeader } from "@/components/page-header";
import { CardSkeletons, EmptyState, ErrorBanner, Notice, Spinner, TableSkeleton } from "@/components/states";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea, Label } from "@/components/ui/textarea";
import { api, errorMessage } from "@/lib/api";
import { decisionMeta, formatDuration, formatRelative, formatTimestamp, truncateMiddle } from "@/lib/format";
import { useLoader } from "@/lib/hooks";
import type { Decision, PolicyEvaluateResponse, PolicyResponse } from "@/lib/types";
import { cn } from "@/lib/utils";
import { useLiveRefresh } from "@/lib/ws";

interface PolicyDocShape {
  untrusted_content?: { action?: string; applies_to?: string; patterns?: unknown[] };
  redaction?: { fields?: unknown[]; headers?: unknown[]; patterns?: unknown[] };
  destinations?: { allowed?: string[]; denied?: string[] };
  approval?: { timeout_seconds?: number };
  tool_rules?: Record<string, { require_approval?: boolean; risk?: string }>;
}

const MODES: Array<{
  id: string;
  name: string;
  icon: LucideIcon;
  description: string;
  activeClass: string;
  iconClass: string;
}> = [
  {
    id: "observe",
    name: "Observe",
    icon: Eye,
    description: "Evaluate and record every verdict, but let calls continue. Use this to roll out a policy before enforcing it.",
    activeClass: "border-cyan-400/40 bg-cyan-500/[0.08] shadow-[0_0_50px_-26px_rgba(34,211,238,0.65)]",
    iconClass: "border-cyan-400/30 bg-cyan-500/12 text-cyan-300",
  },
  {
    id: "enforce",
    name: "Enforce",
    icon: ShieldCheck,
    description: "Apply every verdict. Deny rules stop calls before they reach the upstream. Approval rules wait for a person.",
    activeClass: "border-emerald-400/40 bg-emerald-500/[0.075] shadow-[0_0_50px_-26px_rgba(52,211,153,0.6)]",
    iconClass: "border-emerald-400/30 bg-emerald-500/12 text-emerald-300",
  },
  {
    id: "require_approval",
    name: "Require approval",
    icon: UserCheck,
    description: "Explicit deny rules still block. Every other tool call pauses until a human approves or rejects it.",
    activeClass: "border-violet-400/40 bg-violet-500/[0.075] shadow-[0_0_50px_-26px_rgba(167,139,250,0.6)]",
    iconClass: "border-violet-400/30 bg-violet-500/12 text-violet-300",
  },
];

const DEFAULT_ARGS = `{
  "to": "maya.chen@acme-robotics.example",
  "subject": "Quarterly follow-up",
  "body": "Hello Maya, here is the summary you requested."
}`;

function CodeChip({ children, tone = "slate" }: { children: ReactNode; tone?: "slate" | "red" | "cyan" | "amber" | "violet" | "emerald" }) {
  const map = {
    slate: "border-border bg-[#0b121b] text-slate-300",
    red: "border-red-500/25 bg-red-500/[0.08] text-red-200",
    cyan: "border-cyan-500/25 bg-cyan-500/[0.08] text-cyan-200",
    amber: "border-amber-500/25 bg-amber-500/[0.08] text-amber-200",
    violet: "border-violet-500/25 bg-violet-500/[0.08] text-violet-200",
    emerald: "border-emerald-500/25 bg-emerald-500/[0.08] text-emerald-200",
  } as const;
  return <span className={cn("inline-flex max-w-full items-center break-all rounded-md border px-1.5 py-0.5 font-mono text-[10px] leading-relaxed", map[tone])}>{children}</span>;
}

function Chips({ items, tone = "slate", empty = "None configured" }: { items: string[]; tone?: "slate" | "red" | "cyan" | "amber" | "violet" | "emerald"; empty?: string }) {
  if (!items || items.length === 0) return <span className="text-[11px] text-slate-600">{empty}</span>;
  return (
    <div className="flex flex-wrap gap-1.5">
      {items.map((item) => (
        <CodeChip key={item} tone={tone}>
          {item}
        </CodeChip>
      ))}
    </div>
  );
}

function SummaryCard({
  icon: Icon,
  title,
  children,
  className,
  iconClass = "border-cyan-400/20 bg-cyan-500/10 text-cyan-300",
}: {
  icon: LucideIcon;
  title: string;
  children: ReactNode;
  className?: string;
  iconClass?: string;
}) {
  return (
    <div className={cn("panel-shine rounded-xl border border-border bg-card p-4", className)}>
      <div className="flex items-center gap-2.5">
        <span className={cn("flex size-7 shrink-0 items-center justify-center rounded-lg border", iconClass)}>
          <Icon className="size-3.5" />
        </span>
        <h3 className="text-[11px] font-semibold uppercase tracking-[0.12em] text-slate-400">{title}</h3>
      </div>
      <div className="mt-3">{children}</div>
    </div>
  );
}

function MiniStat({ label, value, icon: Icon }: { label: string; value: string | number; icon?: LucideIcon }) {
  return (
    <div className="flex items-center justify-between gap-2 rounded-md border border-border/70 bg-[#080d14] px-2.5 py-2">
      <span className="inline-flex items-center gap-1.5 text-[11px] text-slate-500">
        {Icon && <Icon className="size-3 text-slate-600" />}
        {label}
      </span>
      <span className="font-mono text-[11px] font-semibold text-slate-200">{value}</span>
    </div>
  );
}

function PolicyDocumentView({ policy }: { policy: PolicyResponse }) {
  const doc = policy.policy as PolicyDocShape;
  return (
    <div className="space-y-4">
      <div className="grid grid-cols-1 gap-3 lg:grid-cols-3">
        <div className="rounded-xl border border-border bg-card px-4 py-3">
          <div className="text-[10px] font-medium uppercase tracking-wider text-slate-500">Source path</div>
          <div className="mt-1 break-all font-mono text-xs text-slate-200">{policy.source_path || "—"}</div>
        </div>
        <div className="rounded-xl border border-border bg-card px-4 py-3">
          <div className="text-[10px] font-medium uppercase tracking-wider text-slate-500">SHA-256 hash</div>
          <div className="mt-1 break-all font-mono text-xs text-slate-200" title={policy.hash}>
            {policy.hash || "—"}
          </div>
        </div>
        <div className="rounded-xl border border-border bg-card px-4 py-3">
          <div className="text-[10px] font-medium uppercase tracking-wider text-slate-500">Loaded at</div>
          <div className="mt-1 text-xs text-slate-200">
            {formatTimestamp(policy.loaded_at)} <span className="text-slate-500">({formatRelative(policy.loaded_at)})</span>
          </div>
        </div>
      </div>
      <Card>
        <CardHeader className="flex-row items-center justify-between gap-2 space-y-0">
          <div>
            <CardTitle className="flex items-center gap-2">
              <Braces className="size-3.5 text-cyan-300" />
              Active policy document
            </CardTitle>
            <p className="mt-1 text-xs text-slate-500">
              Declarative YAML compiled into an immutable snapshot. Edit the file, then use “Reload policy” to compile and swap it atomically.
            </p>
          </div>
        </CardHeader>
        <CardContent>
          <JsonViewer value={policy.policy} maxHeight={680} />
        </CardContent>
      </Card>
      <p className="text-[10px] leading-relaxed text-slate-600">
        Redaction fields count: {policy.summary.redaction_fields_count}. Approval timeout: {doc.approval?.timeout_seconds ?? "—"}s. Mode is applied after the
        policy verdict; the verdict itself is recorded alongside the applied action in every decision.
      </p>
    </div>
  );
}

export default function PoliciesPage() {
  const policyLoader = useLoader((signal) => api.policy(signal), [], { intervalMs: 30000 });
  const decisionsLoader = useLoader((signal) => api.decisions(50, signal), [], { intervalMs: 30000 });
  const inventoryLoader = useLoader((signal) => api.inventory(signal), [], { intervalMs: 60000 });

  useLiveRefresh(
    () => {
      policyLoader.reload();
      decisionsLoader.reload();
    },
    ["policy.updated", "decision.created", "approval.updated", "traffic.updated"],
    550,
  );
  useLiveRefresh(() => inventoryLoader.reload(), ["inventory.updated", "policy.updated", "traffic.updated"], 900);

  const [tab, setTab] = useState("overview");
  const [reloading, setReloading] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);
  const [actionSuccess, setActionSuccess] = useState<string | null>(null);

  const policy = policyLoader.data;
  const decisions = decisionsLoader.data?.items ?? [];
  const tools = inventoryLoader.data?.tools ?? [];
  const toolNames = useMemo(() => Array.from(new Set(tools.map((tool) => tool.name))).sort((a, b) => a.localeCompare(b)), [tools]);
  const roles = policy?.summary.roles ?? [];

  const [toolChoice, setToolChoice] = useState("");
  const [customTool, setCustomTool] = useState("infra.delete_service");
  const [role, setRole] = useState("");
  const [sessionId, setSessionId] = useState("sim-session-1");
  const [argsText, setArgsText] = useState(DEFAULT_ARGS);
  const [untrusted, setUntrusted] = useState(false);
  const [simLoading, setSimLoading] = useState(false);
  const [simError, setSimError] = useState<string | null>(null);
  const [simResult, setSimResult] = useState<PolicyEvaluateResponse | null>(null);

  useEffect(() => {
    if (!toolChoice) {
      if (toolNames.length > 0) setToolChoice(toolNames[0]);
      else if (inventoryLoader.data) setToolChoice("__custom__");
    }
  }, [toolNames, toolChoice, inventoryLoader.data]);

  useEffect(() => {
    if (!role && roles.length > 0) setRole(roles[0]);
  }, [roles, role]);

  const selectedTool = useMemo(() => tools.find((tool) => tool.name === toolChoice) ?? null, [tools, toolChoice]);
  const effectiveTool = toolChoice === "__custom__" || toolNames.length === 0 ? customTool.trim() : toolChoice;

  const reloadPolicy = async () => {
    setReloading(true);
    setActionError(null);
    setActionSuccess(null);
    try {
      const next = await api.reloadPolicy();
      policyLoader.setData(next);
      decisionsLoader.reload();
      setActionSuccess(`Policy reloaded from ${next.source_path}. Active mode: ${next.mode}. Hash ${truncateMiddle(next.hash, 10, 6)}.`);
    } catch (err) {
      setActionError(errorMessage(err));
    } finally {
      setReloading(false);
    }
  };

  const runSimulation = async (event: FormEvent) => {
    event.preventDefault();
    setSimError(null);
    setSimResult(null);
    if (!effectiveTool) {
      setSimError("Choose a tool or enter a custom tool name.");
      return;
    }
    if (!role) {
      setSimError("Choose a role to evaluate.");
      return;
    }
    let parsed: unknown;
    try {
      parsed = JSON.parse(argsText.trim() || "{}");
    } catch (err) {
      setSimError(`Arguments must be valid JSON: ${(err as Error).message}`);
      return;
    }
    if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
      setSimError("Arguments must be a JSON object, for example {\"to\": \"a@example.invalid\"}.");
      return;
    }
    setSimLoading(true);
    try {
      const result = await api.evaluatePolicy({
        tool: effectiveTool,
        server_id: selectedTool?.server_id,
        role,
        session_id: sessionId.trim() || "sim-session-1",
        agent_id: "policy-simulator",
        arguments: parsed as Record<string, unknown>,
        untrusted,
      });
      setSimResult(result);
    } catch (err) {
      setSimError(errorMessage(err));
    } finally {
      setSimLoading(false);
    }
  };

  const resetSimulator = () => {
    setSimResult(null);
    setSimError(null);
    setArgsText(DEFAULT_ARGS);
    setUntrusted(false);
  };

  const doc = (policy?.policy ?? {}) as PolicyDocShape;
  const untrustedAction = policy?.summary.untrusted_action ?? doc.untrusted_content?.action ?? "";
  const untrustedTone =
    untrustedAction === "deny"
      ? "border-red-500/25 bg-red-500/[0.08] text-red-200"
      : untrustedAction === "require_approval"
        ? "border-violet-500/25 bg-violet-500/[0.08] text-violet-200"
        : "border-slate-600/40 bg-slate-800/50 text-slate-300";
  const simMeta = simResult ? decisionMeta(simResult.result) : null;
  const stale = policyLoader.error || decisionsLoader.error || inventoryLoader.error;

  return (
    <div>
      <PageHeader
        kicker="Deterministic control"
        icon={Scale}
        title="Policy & decisions"
        description="A declarative YAML policy evaluated before every tool call. Decisions are deterministic and carry a machine-readable reason plus a plain-language explanation."
        actions={
          <>
            <Button variant="outline" size="sm" onClick={policyLoader.reload} disabled={policyLoader.refreshing || policyLoader.loading}>
              <RefreshCw className={policyLoader.refreshing ? "animate-spin" : ""} />
              Refresh
            </Button>
            <Button size="sm" onClick={() => void reloadPolicy()} disabled={reloading}>
              {reloading ? <Spinner /> : <RotateCcw />}
              Reload policy
            </Button>
          </>
        }
      />

      {actionError && (
        <ErrorBanner
          message={actionError}
          title="Policy reload failed — the previous policy is still active"
          className="mb-4"
        />
      )}
      {actionSuccess && (
        <Notice tone="success" icon={Check} title="Policy active" className="mb-4">
          {actionSuccess}
        </Notice>
      )}
      {policyLoader.error && (
        <ErrorBanner message={policyLoader.error} title={policy ? "Policy refresh failed" : "Could not load policy"} onRetry={policyLoader.retry} className="mb-4" />
      )}
      {stale && !policyLoader.error && (
        <ErrorBanner
          message={decisionsLoader.error || inventoryLoader.error || policyLoader.error || ""}
          title="Some policy data could not be refreshed"
          onRetry={() => {
            decisionsLoader.reload();
            inventoryLoader.reload();
          }}
          className="mb-4"
        />
      )}

      {policyLoader.loading && !policy ? (
        <div className="space-y-4">
          <div className="grid gap-3 md:grid-cols-3">
            {Array.from({ length: 3 }).map((_, i) => (
              <div key={i} className="rounded-xl border border-border bg-card p-4">
                <div className="h-4 w-24 animate-pulse rounded bg-[#172230]" />
                <div className="mt-3 h-3 w-full animate-pulse rounded bg-[#172230]" />
                <div className="mt-2 h-3 w-3/4 animate-pulse rounded bg-[#172230]" />
              </div>
            ))}
          </div>
          <CardSkeletons count={4} />
          <TableSkeleton rows={5} />
        </div>
      ) : policy ? (
        <>
          <div className="mb-5 flex flex-wrap items-center gap-x-4 gap-y-1 rounded-lg border border-border bg-[#080d14]/70 px-4 py-2.5 text-[11px] text-slate-500">
            <span className="inline-flex items-center gap-1.5">
              <FileJson className="size-3 text-cyan-400/80" />
              <span className="font-mono text-slate-300">{policy.source_path || "policy"}</span>
            </span>
            <span title={policy.hash}>
              hash <span className="font-mono text-slate-400">{truncateMiddle(policy.hash, 12, 8)}</span>
            </span>
            <span>
              loaded <span className="text-slate-400">{formatRelative(policy.loaded_at)}</span>
            </span>
            <span className="ml-auto">
              active mode <span className="font-mono font-semibold text-cyan-300">{policy.mode}</span>
            </span>
          </div>

          <Tabs value={tab} onValueChange={setTab}>
            <TabsList>
              <TabsTrigger value="overview">
                <SlidersHorizontal />
                Overview
              </TabsTrigger>
              <TabsTrigger value="document">
                <Code2 />
                Policy document
              </TabsTrigger>
            </TabsList>

            <TabsContent value="overview" className="space-y-5">
              <section aria-label="Operating mode">
                <div className="mb-2 text-[10px] font-semibold uppercase tracking-[0.16em] text-slate-500">Operating mode</div>
                <div className="grid gap-3 md:grid-cols-3">
                  {MODES.map((mode) => {
                    const active = policy.mode === mode.id;
                    const Icon = mode.icon;
                    return (
                      <div
                        key={mode.id}
                        className={cn(
                          "relative rounded-xl border p-4 transition-all",
                          active ? mode.activeClass : "border-border bg-card/60 opacity-70",
                        )}
                      >
                        <div className="flex items-start justify-between gap-2">
                          <div className="flex items-center gap-2.5">
                            <span className={cn("flex size-8 items-center justify-center rounded-lg border", active ? mode.iconClass : "border-border bg-[#0c141e] text-slate-500")}>
                              <Icon className="size-4" />
                            </span>
                            <div>
                              <div className={cn("text-sm font-semibold", active ? "text-white" : "text-slate-300")}>{mode.name}</div>
                              <div className="font-mono text-[10px] text-slate-500">{mode.id}</div>
                            </div>
                          </div>
                          {active && (
                            <span className="inline-flex items-center gap-1 rounded-full border border-white/10 bg-black/25 px-2 py-0.5 text-[9px] font-semibold uppercase tracking-wider text-white">
                              <span className="size-1.5 rounded-full bg-current" />
                              Active
                            </span>
                          )}
                        </div>
                        <p className={cn("mt-3 text-[11px] leading-relaxed", active ? "text-slate-300" : "text-slate-500")}>{mode.description}</p>
                      </div>
                    );
                  })}
                </div>
                <p className="mt-2 text-[10px] text-slate-600">Change the mode in the policy YAML and select “Reload policy”. Reloading validates the full document first and keeps the previous policy on error.</p>
              </section>

              <section aria-label="Policy summary" className="grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-4">
                <SummaryCard icon={ListChecks} title="Tool allowlist">
                  <Chips items={policy.summary.tool_allow ?? []} tone="cyan" empty="No tool allowlist — every non-denied tool passes the allow step" />
                </SummaryCard>
                <SummaryCard icon={Ban} title="Tool denylist" iconClass="border-red-400/20 bg-red-500/10 text-red-300">
                  <Chips items={policy.summary.tool_deny ?? []} tone="red" empty="No deny patterns configured" />
                </SummaryCard>
                <SummaryCard icon={Users} title="Roles" iconClass="border-violet-400/20 bg-violet-500/10 text-violet-300">
                  <Chips items={policy.summary.roles ?? []} tone="violet" />
                </SummaryCard>
                <SummaryCard icon={ShieldAlert} title="Approval requirements" iconClass="border-amber-400/20 bg-amber-500/10 text-amber-300">
                  <div className="space-y-2.5">
                    <div>
                      <div className="mb-1 text-[10px] uppercase tracking-wider text-slate-500">By risk level</div>
                      <Chips items={policy.summary.approval_risk_levels ?? []} tone="amber" empty="No risk-based approvals" />
                    </div>
                    <div>
                      <div className="mb-1 text-[10px] uppercase tracking-wider text-slate-500">By tool</div>
                      <Chips items={policy.summary.approval_tools ?? []} tone="amber" empty="No tool-specific approvals" />
                    </div>
                    {doc.approval?.timeout_seconds !== undefined && (
                      <div className="text-[10px] text-slate-500">Timeout: {doc.approval.timeout_seconds}s</div>
                    )}
                  </div>
                </SummaryCard>

                <SummaryCard icon={Gauge} title="Rate limits & budgets" iconClass="border-cyan-400/20 bg-cyan-500/10 text-cyan-300">
                  <div className="space-y-1.5">
                    <MiniStat
                      label="Default rate limit"
                      value={`${policy.summary.rate_limit_default?.max_calls ?? "—"} / ${policy.summary.rate_limit_default?.window_seconds ?? "—"}s`}
                    />
                    <MiniStat label="Max calls per session" value={policy.summary.max_tool_calls_per_session ?? "—"} icon={Wallet} />
                    <MiniStat label="Max distinct tools" value={policy.summary.max_distinct_tools_per_session ?? "—"} icon={Sparkles} />
                    <MiniStat label="Max session duration" value={formatDuration((policy.summary.max_session_seconds ?? 0) * 1000)} icon={History} />
                  </div>
                </SummaryCard>
                <SummaryCard icon={Globe} title="Destination restrictions" iconClass="border-emerald-400/20 bg-emerald-500/10 text-emerald-300">
                  <div className="space-y-2.5">
                    <div>
                      <div className="mb-1 text-[10px] uppercase tracking-wider text-slate-500">Allowed destinations</div>
                      <Chips items={policy.summary.destinations_allowed ?? []} tone="emerald" empty="No destination allowlist" />
                    </div>
                    {(doc.destinations?.denied ?? []).length > 0 && (
                      <div>
                        <div className="mb-1 text-[10px] uppercase tracking-wider text-slate-500">Denied destinations</div>
                        <Chips items={doc.destinations?.denied ?? []} tone="red" />
                      </div>
                    )}
                  </div>
                </SummaryCard>
                <SummaryCard icon={ShieldOff} title="Untrusted content" iconClass="border-amber-400/20 bg-amber-500/10 text-amber-300">
                  <div className="space-y-2.5">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className={cn("inline-flex items-center rounded-md border px-2 py-0.5 text-[11px] font-semibold", untrustedTone)}>
                        {untrustedAction || "not configured"}
                      </span>
                      {doc.untrusted_content?.applies_to && <span className="text-[10px] text-slate-500">applies to {doc.untrusted_content.applies_to}</span>}
                    </div>
                    <p className="text-[11px] leading-relaxed text-slate-500">
                      Triggered by the agent's trust label or configured content patterns. Applies before approval and rate-limit checks.
                    </p>
                    <div className="text-[10px] text-slate-500">
                      Pattern count: <span className="font-mono text-slate-300">{doc.untrusted_content?.patterns?.length ?? 0}</span>
                    </div>
                  </div>
                </SummaryCard>
                <SummaryCard icon={Database} title="Sensitive data redaction" iconClass="border-violet-400/20 bg-violet-500/10 text-violet-300">
                  <div className="space-y-1.5">
                    <MiniStat label="Sensitive JSON fields" value={policy.summary.redaction_fields_count ?? doc.redaction?.fields?.length ?? 0} />
                    <MiniStat label="Sensitive headers" value={doc.redaction?.headers?.length ?? "—"} />
                    <MiniStat label="Regex patterns" value={doc.redaction?.patterns?.length ?? "—"} />
                    <MiniStat label="Global read-only mode" value={policy.summary.read_only_global ? "Enabled" : "Disabled"} />
                  </div>
                </SummaryCard>
              </section>

              <div className="grid gap-4 xl:grid-cols-12">
                <Card className="overflow-hidden xl:col-span-8">
                  <CardHeader className="flex-row items-center justify-between gap-2 space-y-0">
                    <div>
                      <CardTitle className="flex items-center gap-2">
                        <History className="size-3.5 text-cyan-300" />
                        Recent policy decisions
                        <span className="rounded-md border border-border bg-secondary px-1.5 py-0.5 font-mono text-[10px] font-normal text-slate-400">{decisions.length}</span>
                      </CardTitle>
                      <p className="mt-1 text-xs text-slate-500">Every gated tool call, newest first. In observe mode the verdict is shown next to the action that was actually applied.</p>
                    </div>
                  </CardHeader>
                  <CardContent className="px-0 pb-0">
                    {decisionsLoader.loading && !decisionsLoader.data ? (
                      <div className="px-5 pb-5">
                        <TableSkeleton rows={4} />
                      </div>
                    ) : decisions.length === 0 ? (
                      <div className="px-5 pb-5">
                        <EmptyState icon={ShieldCheck} title="No policy decisions yet" description="Gated tool calls through the MCP proxy or HTTP gateway create a decision record." className="py-10" />
                      </div>
                    ) : (
                      <Table className="min-w-[780px]">
                        <TableHeader>
                          <TableRow className="hover:bg-transparent">
                            <TableHead>Time</TableHead>
                            <TableHead>Tool / reason</TableHead>
                            <TableHead>Decision</TableHead>
                            <TableHead>Risk</TableHead>
                            <TableHead>Session</TableHead>
                          </TableRow>
                        </TableHeader>
                        <TableBody>
                          {decisions.map((decision: Decision) => (
                            <TableRow key={decision.id}>
                              <TableCell className="whitespace-nowrap py-2.5 font-mono text-[11px] text-slate-400" title={formatTimestamp(decision.timestamp)}>
                                {formatTimestamp(decision.timestamp, { month: undefined, day: undefined })}
                              </TableCell>
                              <TableCell className="max-w-[320px] py-2.5">
                                <div className="truncate font-mono text-xs text-cyan-200" title={decision.tool_name}>
                                  {decision.tool_name || "—"}
                                </div>
                                <div className="mt-0.5 flex items-center gap-1.5">
                                  <span className="shrink-0 font-mono text-[10px] text-slate-400">{decision.reason_code}</span>
                                  <span className="truncate text-[10px] text-slate-600" title={decision.explanation}>
                                    {decision.explanation}
                                  </span>
                                </div>
                              </TableCell>
                              <TableCell className="py-2.5">
                                <DecisionBadge item={decision} />
                              </TableCell>
                              <TableCell className="py-2.5">
                                <RiskBadge risk={decision.risk} />
                              </TableCell>
                              <TableCell className="max-w-[140px] truncate py-2.5 font-mono text-[10px] text-slate-500" title={decision.session_id}>
                                {decision.session_id || "—"}
                              </TableCell>
                            </TableRow>
                          ))}
                        </TableBody>
                      </Table>
                    )}
                  </CardContent>
                </Card>

                <Card className="xl:col-span-4">
                  <CardHeader className="flex-row items-start justify-between gap-2 space-y-0">
                    <div>
                      <CardTitle className="flex items-center gap-2">
                        <Sparkles className="size-3.5 text-violet-300" />
                        Policy simulator
                      </CardTitle>
                      <p className="mt-1 text-xs text-slate-500">Dry-run evaluation. No traffic, decision or approval is created.</p>
                    </div>
                    <Button variant="ghost" size="icon-sm" onClick={resetSimulator} aria-label="Reset simulator" title="Reset simulator">
                      <RotateCcw />
                    </Button>
                  </CardHeader>
                  <CardContent>
                    <form onSubmit={(event) => void runSimulation(event)} className="space-y-3">
                      <div>
                        <Label htmlFor="sim-tool" className="mb-1.5 block">
                          Tool
                        </Label>
                        {toolNames.length > 0 ? (
                          <Select value={toolChoice} onValueChange={setToolChoice}>
                            <SelectTrigger id="sim-tool" aria-label="Tool to evaluate">
                              <SelectValue placeholder="Choose a tool" />
                            </SelectTrigger>
                            <SelectContent className="max-w-[min(420px,90vw)]">
                              {toolNames.map((name) => (
                                <SelectItem key={name} value={name} className="font-mono text-xs">
                                  {name}
                                </SelectItem>
                              ))}
                              <SelectItem value="__custom__" className="font-mono text-xs text-slate-400">
                                Custom tool name…
                              </SelectItem>
                            </SelectContent>
                          </Select>
                        ) : (
                          <Input id="sim-tool" value={customTool} onChange={(event) => setCustomTool(event.target.value)} placeholder="tool.name" className="font-mono text-xs" />
                        )}
                        {toolNames.length > 0 && toolChoice === "__custom__" && (
                          <Input value={customTool} onChange={(event) => setCustomTool(event.target.value)} placeholder="tool.name" className="mt-2 font-mono text-xs" aria-label="Custom tool name" />
                        )}
                      </div>

                      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                        <div>
                          <Label htmlFor="sim-role" className="mb-1.5 block">
                            Role
                          </Label>
                          {roles.length > 0 ? (
                            <Select value={role} onValueChange={setRole}>
                              <SelectTrigger id="sim-role" aria-label="Role to evaluate">
                                <SelectValue placeholder="Choose a role" />
                              </SelectTrigger>
                              <SelectContent>
                                {roles.map((item) => (
                                  <SelectItem key={item} value={item} className="font-mono text-xs">
                                    {item}
                                  </SelectItem>
                                ))}
                              </SelectContent>
                            </Select>
                          ) : (
                            <Input id="sim-role" value={role} onChange={(event) => setRole(event.target.value)} placeholder="role" />
                          )}
                        </div>
                        <div>
                          <Label htmlFor="sim-session" className="mb-1.5 block">
                            Session id
                          </Label>
                          <Input id="sim-session" value={sessionId} onChange={(event) => setSessionId(event.target.value)} placeholder="sim-session-1" className="font-mono text-xs" />
                        </div>
                      </div>

                      <div>
                        <Label htmlFor="sim-args" className="mb-1.5 block">
                          Arguments (JSON object)
                        </Label>
                        <Textarea
                          id="sim-args"
                          value={argsText}
                          onChange={(event) => setArgsText(event.target.value)}
                          rows={8}
                          spellCheck={false}
                          className="min-h-[150px]"
                          aria-label="Tool arguments as JSON"
                        />
                      </div>

                      <label className="flex cursor-pointer items-start gap-2.5 rounded-lg border border-border bg-[#080d14] px-3 py-2.5">
                        <input
                          type="checkbox"
                          checked={untrusted}
                          onChange={(event) => setUntrusted(event.target.checked)}
                          className="mt-0.5 size-4 cursor-pointer accent-cyan-500"
                        />
                        <span>
                          <span className="block text-xs font-medium text-slate-200">Treat arguments as untrusted content</span>
                          <span className="mt-0.5 block text-[10px] leading-relaxed text-slate-500">Simulates external text flowing into this tool call.</span>
                        </span>
                      </label>

                      {simError && (
                        <div role="alert" className="rounded-lg border border-red-500/25 bg-red-500/[0.07] px-3 py-2 text-[11px] leading-relaxed text-red-200">
                          {simError}
                        </div>
                      )}

                      <Button type="submit" className="w-full" disabled={simLoading}>
                        {simLoading ? <Spinner /> : <ShieldCheck />}
                        Evaluate against policy
                      </Button>
                    </form>

                    {simResult && simMeta && (
                      <div className="mt-4 rounded-xl border border-[#243447] bg-[#070c12] p-3.5">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <span className="text-[10px] font-semibold uppercase tracking-[0.14em] text-slate-500">Dry-run result</span>
                          <span className="font-mono text-[10px] text-slate-600">{formatTimestamp(simResult.evaluated_at)}</span>
                        </div>
                        <div className="mt-2.5 flex flex-wrap items-center gap-1.5">
                          <span className={cn("inline-flex items-center gap-1.5 rounded-md border px-2 py-0.5 text-[11px] font-medium", simMeta.tone)}>
                            <span className={cn("size-1.5 rounded-full", simMeta.dot)} />
                            {simMeta.label}
                          </span>
                          <RiskBadge risk={simResult.result.risk} />
                        </div>
                        <div className="mt-2.5 rounded-md border border-cyan-500/20 bg-cyan-500/[0.06] px-2.5 py-1.5 font-mono text-[11px] text-cyan-200">
                          {simResult.result.reason_code}
                        </div>
                        <p className="mt-2.5 text-xs leading-relaxed text-slate-300">{simResult.result.explanation}</p>
                        <div className="mt-3 grid grid-cols-2 gap-2 text-[10px]">
                          <div className="rounded-md border border-border/70 bg-[#0b121b] px-2.5 py-2">
                            <div className="uppercase tracking-wider text-slate-500">Verdict (effect)</div>
                            <div className="mt-0.5 font-mono text-slate-200">{simResult.result.effect}</div>
                          </div>
                          <div className="rounded-md border border-border/70 bg-[#0b121b] px-2.5 py-2">
                            <div className="uppercase tracking-wider text-slate-500">Applied action</div>
                            <div className="mt-0.5 font-mono text-slate-200">
                              {simResult.result.action}
                              {simResult.result.observed_only ? <span className="ml-1 text-amber-300">(observed)</span> : null}
                            </div>
                          </div>
                          <div className="rounded-md border border-border/70 bg-[#0b121b] px-2.5 py-2">
                            <div className="uppercase tracking-wider text-slate-500">Mode</div>
                            <div className="mt-0.5 font-mono text-slate-200">{simResult.result.mode}</div>
                          </div>
                          <div className="rounded-md border border-border/70 bg-[#0b121b] px-2.5 py-2">
                            <div className="uppercase tracking-wider text-slate-500">Matched rule</div>
                            <div className="mt-0.5 break-all font-mono text-slate-200">{simResult.result.rule || "—"}</div>
                          </div>
                        </div>
                      </div>
                    )}
                  </CardContent>
                </Card>
              </div>
            </TabsContent>

            <TabsContent value="document">
              <PolicyDocumentView policy={policy} />
            </TabsContent>
          </Tabs>
        </>
      ) : !policyLoader.error ? (
        <EmptyState icon={Scale} title="Policy response was empty" description="Check the AgentScope server logs for details." />
      ) : null}
    </div>
  );
}
