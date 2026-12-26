"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useState } from "react";
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  Ban,
  Bug,
  Check,
  CircleCheckBig,
  Clock3,
  Eye,
  FileText,
  FlaskConical,
  Gauge,
  Inbox,
  Layers,
  LayoutDashboard,
  Network,
  RefreshCw,
  Server,
  ShieldAlert,
  Timer,
  UserCheck,
  Users,
  Wrench,
  X,
} from "lucide-react";
import {
  Area,
  CartesianGrid,
  Cell,
  ComposedChart,
  Line,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { DecisionBadge, RiskBadge } from "@/components/badges";
import { MetricCard } from "@/components/metric-card";
import { PageHeader } from "@/components/page-header";
import { EmptyState, ErrorBanner, Notice, Spinner } from "@/components/states";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { api, errorMessage } from "@/lib/api";
import {
  approvalIsExpired,
  formatBucketLabel,
  formatDuration,
  formatLatency,
  formatNumber,
  formatPercent,
  formatRelative,
  formatTime,
  formatTimestamp,
  prettyJson,
  SEVERITY_COLORS,
  SEVERITY_LABELS,
} from "@/lib/format";
import { useLoader } from "@/lib/hooks";
import type { ActivityPoint, Approval, Severity } from "@/lib/types";
import { useLiveRefresh } from "@/lib/ws";

interface TooltipEntry {
  name?: string;
  value?: number | string;
  color?: string;
  dataKey?: string;
  payload?: Record<string, unknown>;
}

function ActivityTooltip({ active, payload, label }: { active?: boolean; payload?: TooltipEntry[]; label?: string | number }) {
  if (!active || !payload || payload.length === 0) return null;
  const point = payload[0]?.payload as unknown as ActivityPoint | undefined;
  if (!point) return null;
  return (
    <div className="min-w-[170px] rounded-lg border border-[#2a3a4e] bg-[#0b121b]/95 px-3 py-2.5 text-xs shadow-2xl backdrop-blur">
      <div className="mb-1.5 font-medium text-slate-300">{formatTimestamp(String(label ?? point.bucket), { month: undefined, day: undefined })}</div>
      <div className="space-y-1">
        <div className="flex items-center justify-between gap-4">
          <span className="flex items-center gap-1.5 text-slate-400">
            <span className="size-1.5 rounded-full bg-cyan-400" />
            Invocations
          </span>
          <span className="font-mono text-cyan-200">{point.tool_invocations}</span>
        </div>
        <div className="flex items-center justify-between gap-4">
          <span className="flex items-center gap-1.5 text-slate-400">
            <span className="size-1.5 rounded-full bg-red-400" />
            Blocked
          </span>
          <span className="font-mono text-red-200">{point.blocked_operations}</span>
        </div>
        <div className="flex items-center justify-between gap-4">
          <span className="flex items-center gap-1.5 text-slate-400">
            <span className="size-1.5 rounded-full bg-violet-400" />
            Avg latency
          </span>
          <span className="font-mono text-violet-200">{formatLatency(point.avg_latency_ms)}</span>
        </div>
      </div>
    </div>
  );
}

function SeverityTooltip({ active, payload }: { active?: boolean; payload?: TooltipEntry[] }) {
  if (!active || !payload || payload.length === 0) return null;
  const item = payload[0];
  return (
    <div className="rounded-lg border border-[#2a3a4e] bg-[#0b121b]/95 px-3 py-2 text-xs shadow-2xl">
      <span className="text-slate-300">{String(item.name ?? item.payload?.name ?? "")}</span>
      <span className="ml-2 font-mono font-semibold" style={{ color: item.payload?.color as string | undefined }}>
        {String(item.value ?? 0)}
      </span>
    </div>
  );
}

function DashboardSkeleton() {
  return (
    <div className="space-y-5">
      <div className="grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-5">
        {Array.from({ length: 10 }).map((_, i) => (
          <div key={i} className="rounded-xl border border-border bg-card p-4">
            <Skeleton className="h-3 w-24" />
            <Skeleton className="mt-3 h-8 w-16" />
            <Skeleton className="mt-3 h-2.5 w-28" />
          </div>
        ))}
      </div>
      <div className="grid gap-4 xl:grid-cols-3">
        <div className="rounded-xl border border-border bg-card p-5 xl:col-span-2">
          <Skeleton className="h-4 w-40" />
          <Skeleton className="mt-2 h-3 w-64" />
          <Skeleton className="mt-6 h-[250px] w-full" />
        </div>
        <div className="rounded-xl border border-border bg-card p-5">
          <Skeleton className="h-4 w-36" />
          <Skeleton className="mt-2 h-3 w-48" />
          <Skeleton className="mx-auto mt-6 size-44 rounded-full" />
        </div>
      </div>
      <div className="grid gap-4 xl:grid-cols-3">
        <div className="rounded-xl border border-border bg-card p-5">
          <Skeleton className="h-4 w-36" />
          <Skeleton className="mt-4 h-24 w-full" />
        </div>
        <div className="rounded-xl border border-border bg-card p-5 xl:col-span-2">
          <Skeleton className="h-4 w-36" />
          <div className="mt-4 space-y-3">
            {Array.from({ length: 4 }).map((_, i) => (
              <Skeleton key={i} className="h-9 w-full" />
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}

export default function DashboardPage() {
  const router = useRouter();
  const { data, error, loading, refreshing, reload, retry } = useLoader((signal) => api.dashboard(signal), [], { intervalMs: 30000 });
  useLiveRefresh(
    reload,
    [
      "traffic.created",
      "traffic.updated",
      "decision.created",
      "approval.created",
      "approval.updated",
      "finding.created",
      "finding.updated",
      "inventory.updated",
      "lab.completed",
      "metrics.updated",
      "server.health",
      "policy.updated",
    ],
    500,
  );

  const [approvalBusy, setApprovalBusy] = useState<string | null>(null);
  const [approvalError, setApprovalError] = useState<string | null>(null);

  const decide = async (approval: Approval, decision: "approved" | "rejected") => {
    setApprovalBusy(`${approval.id}:${decision}`);
    setApprovalError(null);
    try {
      await api.decideApproval(approval.id, decision);
      reload();
    } catch (err) {
      setApprovalError(errorMessage(err));
      reload();
    } finally {
      setApprovalBusy(null);
    }
  };

  const severityCounts = (["critical", "high", "medium", "low"] as Severity[]).map((key) => ({
    key,
    name: SEVERITY_LABELS[key],
    value: Number(data?.metrics?.findings_by_severity?.[key] ?? 0),
    color: SEVERITY_COLORS[key],
  }));
  const findingsTotal = severityCounts.reduce((sum, item) => sum + item.value, 0);
  const pieData = severityCounts.filter((item) => item.value > 0);
  const activityData = (data?.activity ?? []).map((point) => ({
    ...point,
    label: formatBucketLabel(point.bucket),
  }));
  const hasActivity = activityData.some((p) => p.tool_invocations > 0 || p.blocked_operations > 0 || p.avg_latency_ms > 0);
  const metrics = data?.metrics;
  const pending = data?.pending_approvals ?? [];
  const prov = metrics?.provenance;
  const coverageText = (value: number | null | undefined) => (value === null || value === undefined ? "Unknown" : formatPercent(value));

  return (
    <div>
      <PageHeader
        kicker="Overview"
        icon={LayoutDashboard}
        title="Security control room"
        description="Live view of agent traffic, policy verdicts, validation runs and findings. Every metric is computed by the local AgentScope backend."
        actions={
          <>
            <Button variant="outline" size="sm" onClick={reload} disabled={refreshing || loading} aria-label="Refresh dashboard">
              <RefreshCw className={refreshing ? "animate-spin" : ""} />
              Refresh
            </Button>
            <Button variant="secondary" size="sm" asChild>
              <Link href="/lab">
                <FlaskConical />
                Run validation
              </Link>
            </Button>
            <Button size="sm" asChild>
              <Link href="/traffic">
                <Activity />
                Inspect traffic
              </Link>
            </Button>
          </>
        }
      />

      {error && <ErrorBanner message={error} onRetry={retry} className="mb-5" title={data ? "Dashboard refresh failed" : "Could not load the dashboard"} />}

      {loading && !data ? (
        <DashboardSkeleton />
      ) : data && metrics ? (
        <div className="space-y-5">
          <section aria-label="Key metrics" className="grid grid-cols-1 gap-3 min-[420px]:grid-cols-2 lg:grid-cols-3 xl:grid-cols-5">
            <MetricCard label="Connected agents" value={formatNumber(metrics.connected_agents)} icon={Users} tone="cyan" hint="Active in the last 15 minutes" />
            <MetricCard label="Connected MCP servers" value={formatNumber(metrics.connected_mcp_servers)} icon={Server} tone="emerald" hint="Healthy configured upstreams" />
            <MetricCard label="Registered tools" value={formatNumber(metrics.registered_tools)} icon={Wrench} tone="violet" hint="MCP tools and configured HTTP tools" />
            <MetricCard label="Tool invocations" value={formatNumber(metrics.tool_invocations)} icon={Activity} tone="cyan" hint="Executed calls across all transports" />
            <MetricCard label="Policy violations" value={formatNumber(metrics.policy_violations)} icon={ShieldAlert} tone="red" hint="Deny and approval verdicts" />
            <MetricCard label="Blocked operations" value={formatNumber(metrics.blocked_operations)} icon={Ban} tone="orange" hint="Stopped before reaching upstream" />
            <MetricCard label="Pending approvals" value={formatNumber(metrics.pending_approvals)} icon={UserCheck} tone="amber" hint="Waiting for a human decision" />
            <MetricCard
              label="Security test pass rate"
              value={metrics.security_test_pass_rate === null || metrics.security_test_pass_rate === undefined ? "—" : formatPercent(metrics.security_test_pass_rate)}
              icon={FlaskConical}
              tone={metrics.security_test_pass_rate === null || metrics.security_test_pass_rate === 1 ? "emerald" : "amber"}
              hint={metrics.security_test_pass_rate === null ? "No lab run recorded yet" : "Latest validation lab run"}
            />
            <MetricCard label="Avg tool latency" value={formatLatency(metrics.avg_tool_latency_ms)} icon={Timer} tone="cyan" hint="Mean duration of executed tool calls" />
            <MetricCard
              label="Findings by severity"
              value={formatNumber(findingsTotal)}
              icon={Bug}
              tone="red"
              hint={
                <span className="flex flex-wrap items-center gap-x-2.5 gap-y-1">
                  {severityCounts.map((item) => (
                    <span key={item.key} className="inline-flex items-center gap-1">
                      <span className="size-1.5 rounded-full" style={{ backgroundColor: item.color }} />
                      {item.name} <span className="font-mono text-slate-300">{item.value}</span>
                    </span>
                  ))}
                </span>
              }
            />
          </section>

          <section aria-label="Data flow provenance" className="space-y-3">
            <div className="flex flex-wrap items-end justify-between gap-2">
              <div>
                <h2 className="flex items-center gap-2 text-sm font-semibold text-white">
                  <Network className="size-4 text-cyan-300" />
                  Data flow provenance
                </h2>
                <p className="mt-1 text-xs text-slate-500">
                  Backend-derived data flow metrics. Coverage is shown as unknown when no denominator exists; nothing is estimated.
                  {prov?.last_analysis_at ? ` Last analysis ${formatRelative(prov.last_analysis_at)}.` : " No provenance analysis recorded yet."}
                </p>
              </div>
              <Button variant="outline" size="sm" asChild>
                <Link href="/provenance">
                  <Network />
                  Open Data Flow
                </Link>
              </Button>
            </div>
            {prov ? (
              <div className="grid grid-cols-1 gap-3 min-[420px]:grid-cols-2 lg:grid-cols-3 xl:grid-cols-6" data-testid="provenance-metrics">
                <MetricCard label="Classified operations" value={formatNumber(prov.classified_operations)} icon={FileText} tone="cyan" hint="Observed tool and memory operations with a sensitivity result" />
                <MetricCard label="Unclassified operations" value={formatNumber(prov.unclassified_operations)} icon={Layers} tone={prov.unclassified_operations > 0 ? "amber" : "slate"} hint="Operations with sensitivity unknown" />
                <MetricCard label="Sensitive observations" value={formatNumber(prov.sensitive_observations)} icon={ShieldAlert} tone="orange" hint="Confidential, restricted or credential nodes" />
                <MetricCard label="Untrusted observations" value={formatNumber(prov.untrusted_observations)} icon={Eye} tone="red" hint="Nodes classified untrusted or mixed trust" />
                <MetricCard label="Blocked sensitive operations" value={formatNumber(prov.blocked_sensitive_operations)} icon={Ban} tone="orange" hint="Stopped before execution; blocking does not imply data loss" />
                <MetricCard label="Pending sensitive operations" value={formatNumber(prov.pending_sensitive_operations)} icon={Clock3} tone="amber" hint="Proposed or waiting for a reviewer decision" />
                <MetricCard label="Approved sensitive operations" value={formatNumber(prov.approved_sensitive_operations)} icon={UserCheck} tone="cyan" hint="Approval granted; completion is counted separately" />
                <MetricCard label="Completed sensitive operations" value={formatNumber(prov.completed_sensitive_operations)} icon={CircleCheckBig} tone="violet" hint="Executed operations associated with sensitive data" />
                <MetricCard label="Incomplete traces" value={formatNumber(prov.incomplete_traces)} icon={AlertTriangle} tone={prov.incomplete_traces > 0 ? "amber" : "slate"} hint="Analysis lacking required evidence; conclusions are limited" />
                <MetricCard
                  label="Classification coverage"
                  value={coverageText(prov.classification_coverage)}
                  icon={Gauge}
                  tone={prov.classification_coverage === null || prov.classification_coverage === undefined ? "slate" : "cyan"}
                  hint={
                    prov.classification_coverage === null || prov.classification_coverage === undefined
                      ? "Unknown — no observed operations yet"
                      : `${prov.classified_operations} of ${prov.classified_operations + prov.unclassified_operations} operations classified`
                  }
                />
                <MetricCard
                  label="Provenance coverage"
                  value={coverageText(prov.provenance_coverage)}
                  icon={Network}
                  tone={prov.provenance_coverage === null || prov.provenance_coverage === undefined ? "slate" : "emerald"}
                  hint={
                    prov.provenance_coverage === null || prov.provenance_coverage === undefined
                      ? "Unknown — no traces observed yet"
                      : `${prov.analyzed_traces} of ${prov.total_traces} observed traces analysed`
                  }
                />
              </div>
            ) : (
              <Notice tone="info" title="Data flow metrics are unknown">
                The backend did not return provenance metrics for this response. Counts are not estimated.
              </Notice>
            )}
          </section>

          <section className="grid gap-4 xl:grid-cols-3" aria-label="Charts">
            <Card className="xl:col-span-2">
              <CardHeader className="flex-row items-start justify-between gap-3 space-y-0">
                <div>
                  <CardTitle>Traffic & latency</CardTitle>
                  <CardDescription className="mt-1">Tool invocations, blocked operations and mean latency over the last 24 hours.</CardDescription>
                </div>
                <div className="hidden items-center gap-4 pt-1 text-[11px] text-slate-400 sm:flex">
                  <span className="inline-flex items-center gap-1.5">
                    <span className="h-0.5 w-4 rounded bg-cyan-400" />
                    Invocations
                  </span>
                  <span className="inline-flex items-center gap-1.5">
                    <span className="h-0.5 w-4 rounded bg-violet-400" style={{ backgroundImage: "repeating-linear-gradient(90deg,#a78bfa 0 4px,transparent 4px 7px)" }} />
                    Avg latency
                  </span>
                </div>
              </CardHeader>
              <CardContent>
                {hasActivity ? (
                  <div className="h-[264px] w-full">
                    <ResponsiveContainer width="100%" height="100%">
                      <ComposedChart data={activityData} margin={{ top: 8, right: 4, left: -20, bottom: 0 }}>
                        <defs>
                          <linearGradient id="invGradient" x1="0" y1="0" x2="0" y2="1">
                            <stop offset="0%" stopColor="#22d3ee" stopOpacity={0.32} />
                            <stop offset="95%" stopColor="#22d3ee" stopOpacity={0.01} />
                          </linearGradient>
                        </defs>
                        <CartesianGrid strokeDasharray="3 3" stroke="#1b2634" vertical={false} />
                        <XAxis dataKey="label" tick={{ fill: "#6b7b90", fontSize: 10 }} tickLine={false} axisLine={false} interval="preserveStartEnd" minTickGap={22} />
                        <YAxis yAxisId="calls" allowDecimals={false} tick={{ fill: "#6b7b90", fontSize: 10 }} tickLine={false} axisLine={false} width={36} />
                        <YAxis
                          yAxisId="latency"
                          orientation="right"
                          tick={{ fill: "#6b7b90", fontSize: 10 }}
                          tickLine={false}
                          axisLine={false}
                          width={46}
                          tickFormatter={(v) => `${Math.round(Number(v))}ms`}
                        />
                        <Tooltip content={<ActivityTooltip />} cursor={{ stroke: "#334155", strokeDasharray: "3 3" }} />
                        <Area
                          yAxisId="calls"
                          type="monotone"
                          dataKey="tool_invocations"
                          name="Tool invocations"
                          stroke="#22d3ee"
                          strokeWidth={2}
                          fill="url(#invGradient)"
                          dot={false}
                          activeDot={{ r: 4, fill: "#22d3ee", stroke: "#06141a", strokeWidth: 2 }}
                        />
                        <Line
                          yAxisId="latency"
                          type="monotone"
                          dataKey="avg_latency_ms"
                          name="Avg latency"
                          stroke="#a78bfa"
                          strokeWidth={2}
                          strokeDasharray="4 3"
                          dot={false}
                          activeDot={{ r: 4, fill: "#a78bfa", stroke: "#06141a", strokeWidth: 2 }}
                        />
                      </ComposedChart>
                    </ResponsiveContainer>
                  </div>
                ) : (
                  <EmptyState icon={Activity} title="No activity in this window" description="Tool calls sent through the MCP proxy or HTTP gateway will appear here." className="h-[264px]" />
                )}
              </CardContent>
            </Card>

            <Card>
              <CardHeader>
                <CardTitle>Findings by severity</CardTitle>
                <CardDescription className="mt-1">Active findings, excluding resolved and false-positive items.</CardDescription>
              </CardHeader>
              <CardContent>
                {pieData.length > 0 ? (
                  <>
                    <div className="relative mx-auto h-[172px] w-full max-w-[260px]">
                      <ResponsiveContainer width="100%" height="100%">
                        <PieChart>
                          <Pie
                            data={pieData}
                            dataKey="value"
                            nameKey="name"
                            cx="50%"
                            cy="50%"
                            innerRadius={54}
                            outerRadius={78}
                            paddingAngle={3}
                            stroke="none"
                            startAngle={90}
                            endAngle={-270}
                          >
                            {pieData.map((entry) => (
                              <Cell key={entry.key} fill={entry.color} />
                            ))}
                          </Pie>
                          <Tooltip content={<SeverityTooltip />} />
                        </PieChart>
                      </ResponsiveContainer>
                      <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center">
                        <span className="text-2xl font-semibold tracking-tight text-white tabular-nums">{findingsTotal}</span>
                        <span className="text-[10px] font-medium uppercase tracking-[0.16em] text-slate-500">Active</span>
                      </div>
                    </div>
                    <div className="mt-4 grid grid-cols-2 gap-2">
                      {severityCounts.map((item) => (
                        <div key={item.key} className="flex items-center justify-between rounded-lg border border-border/70 bg-[#080d14] px-2.5 py-2">
                          <span className="inline-flex items-center gap-1.5 text-[11px] text-slate-400">
                            <span className="size-1.5 rounded-full" style={{ backgroundColor: item.color }} />
                            {item.name}
                          </span>
                          <span className="font-mono text-xs font-semibold text-slate-200">{item.value}</span>
                        </div>
                      ))}
                    </div>
                  </>
                ) : (
                  <EmptyState icon={Bug} title="No active findings" description="Findings created by the validation lab or seeded scenarios will be grouped here." className="h-[264px]" />
                )}
              </CardContent>
            </Card>
          </section>

          <section className="grid gap-4 xl:grid-cols-3" aria-label="Approvals and recent traffic">
            <Card className="flex flex-col">
              <CardHeader className="flex-row items-center justify-between gap-2 space-y-0">
                <div>
                  <CardTitle className="flex items-center gap-2">
                    Pending approvals
                    <span className="rounded-md border border-border bg-secondary px-1.5 py-0.5 font-mono text-[10px] font-medium text-slate-300">{pending.length}</span>
                  </CardTitle>
                  <CardDescription className="mt-1">Calls paused by policy until a reviewer decides.</CardDescription>
                </div>
              </CardHeader>
              <CardContent className="flex-1">
                {approvalError && <ErrorBanner message={approvalError} title="Approval action failed" className="mb-3" />}
                {pending.length === 0 ? (
                  <div className="flex h-full min-h-[180px] flex-col items-center justify-center rounded-lg border border-dashed border-border bg-[#080d14]/40 px-4 py-8 text-center">
                    <span className="mb-2.5 flex size-9 items-center justify-center rounded-lg border border-emerald-500/20 bg-emerald-500/10 text-emerald-300">
                      <Inbox className="size-4" />
                    </span>
                    <div className="text-xs font-medium text-slate-300">No calls waiting for review</div>
                    <div className="mt-1 text-[11px] text-slate-500">Approval-gated tool calls will pause here.</div>
                  </div>
                ) : (
                  <div className="scrollbar-thin max-h-[430px] space-y-3 overflow-y-auto pr-1">
                    {pending.map((approval) => {
                      const expired = approvalIsExpired(approval);
                      const busyApprove = approvalBusy === `${approval.id}:approved`;
                      const busyReject = approvalBusy === `${approval.id}:rejected`;
                      const busy = busyApprove || busyReject;
                      return (
                        <div key={approval.id} className="rounded-lg border border-border bg-[#080d14] p-3">
                          <div className="flex items-start justify-between gap-2">
                            <div className="min-w-0">
                              <div className="flex flex-wrap items-center gap-1.5">
                                <RiskBadge risk={approval.risk} />
                                <span className="truncate font-mono text-xs font-medium text-cyan-200">{approval.tool_name}</span>
                              </div>
                              <div className="mt-1.5 text-[11px] leading-relaxed text-slate-400">{approval.reason}</div>
                            </div>
                            <span
                              className={`inline-flex shrink-0 items-center gap-1 whitespace-nowrap text-[10px] ${expired ? "text-red-300" : "text-slate-500"}`}
                              title={formatTimestamp(approval.expires_at)}
                            >
                              <Clock3 className="size-3" />
                              {expired ? "Expired" : `Expires ${formatRelative(approval.expires_at)}`}
                            </span>
                          </div>
                          <div className="mt-2 flex flex-wrap items-center gap-x-2 gap-y-1 text-[10px] text-slate-500">
                            <span className="font-mono text-slate-400">{approval.agent_id || "unknown-agent"}</span>
                            <span>·</span>
                            <span className="max-w-[160px] truncate font-mono">{approval.session_id}</span>
                          </div>
                          {approval.arguments !== undefined && approval.arguments !== null && (
                            <pre className="scrollbar-thin mt-2 max-h-24 overflow-auto whitespace-pre-wrap break-all rounded-md border border-border/70 bg-[#05090e] p-2 font-mono text-[10px] leading-relaxed text-slate-400">
                              {prettyJson(approval.arguments)}
                            </pre>
                          )}
                          <div className="mt-2.5 flex items-center gap-2">
                            <Button size="sm" variant="success" className="flex-1" disabled={busy || expired} onClick={() => void decide(approval, "approved")}>
                              {busyApprove ? <Spinner /> : <Check />}
                              Approve
                            </Button>
                            <Button size="sm" variant="destructive" className="flex-1" disabled={busy || expired} onClick={() => void decide(approval, "rejected")}>
                              {busyReject ? <Spinner /> : <X />}
                              Reject
                            </Button>
                          </div>
                        </div>
                      );
                    })}
                  </div>
                )}
              </CardContent>
            </Card>

            <Card className="xl:col-span-2">
              <CardHeader className="flex-row items-center justify-between gap-2 space-y-0">
                <div>
                  <CardTitle>Recent traffic</CardTitle>
                  <CardDescription className="mt-1">Latest MCP and HTTP tool calls observed by the proxy.</CardDescription>
                </div>
                <Button variant="ghost" size="sm" asChild>
                  <Link href="/traffic">
                    View all
                    <ArrowRight />
                  </Link>
                </Button>
              </CardHeader>
              <CardContent>
                {(data.recent_traffic ?? []).length === 0 ? (
                  <EmptyState
                    icon={Activity}
                    title="No traffic captured yet"
                    description="Point an MCP client at /mcp/{server_id} or invoke a configured HTTP tool. Seeded demo traffic appears here after startup with --seed-demo."
                    action={
                      <Button variant="secondary" size="sm" asChild>
                        <Link href="/inventory">Open inventory</Link>
                      </Button>
                    }
                  />
                ) : (
                  <div className="overflow-hidden rounded-lg border border-border/80">
                    <Table>
                      <TableHeader>
                        <TableRow className="hover:bg-transparent">
                          <TableHead className="h-9">Time</TableHead>
                          <TableHead className="h-9">Tool / method</TableHead>
                          <TableHead className="h-9 hidden md:table-cell">Agent</TableHead>
                          <TableHead className="h-9">Decision</TableHead>
                          <TableHead className="h-9 hidden sm:table-cell">Risk</TableHead>
                          <TableHead className="h-9 text-right">Latency</TableHead>
                        </TableRow>
                      </TableHeader>
                      <TableBody>
                        {data.recent_traffic.slice(0, 8).map((t) => (
                          <TableRow
                            key={t.id}
                            className="cursor-pointer"
                            onClick={() => router.push(`/traffic?traffic=${encodeURIComponent(t.id)}`)}
                          >
                            <TableCell className="whitespace-nowrap py-2.5 font-mono text-[11px] text-slate-400" title={formatTimestamp(t.timestamp)}>
                              {formatTime(t.timestamp)}
                            </TableCell>
                            <TableCell className="py-2.5">
                              <Link
                                href={`/traffic?traffic=${encodeURIComponent(t.id)}`}
                                onClick={(e) => e.stopPropagation()}
                                className="block max-w-[240px] truncate font-mono text-xs font-medium text-cyan-200 hover:text-cyan-100 hover:underline"
                              >
                                {t.tool_name || t.method || "request"}
                              </Link>
                              <div className="mt-0.5 flex items-center gap-1.5 text-[10px] text-slate-500">
                                <span className="font-mono">{t.method}</span>
                                <span>·</span>
                                <span className="max-w-[130px] truncate">{t.server_name || t.server_id}</span>
                              </div>
                            </TableCell>
                            <TableCell className="hidden py-2.5 text-xs text-slate-300 md:table-cell">
                              <span className="block max-w-[140px] truncate">{t.agent_id || "—"}</span>
                              <span className="block max-w-[140px] truncate font-mono text-[10px] text-slate-500">{t.session_id}</span>
                            </TableCell>
                            <TableCell className="py-2.5">
                              <DecisionBadge item={t} />
                            </TableCell>
                            <TableCell className="hidden py-2.5 sm:table-cell">
                              <RiskBadge risk={t.risk} />
                            </TableCell>
                            <TableCell className="whitespace-nowrap py-2.5 text-right font-mono text-[11px] text-slate-400">{formatDuration(t.duration_ms)}</TableCell>
                          </TableRow>
                        ))}
                      </TableBody>
                    </Table>
                  </div>
                )}
                <div className="mt-3 flex flex-wrap items-center justify-between gap-2 text-[10px] text-slate-600">
                  <span className="inline-flex items-center gap-1.5">
                    <span className="size-1.5 rounded-full bg-emerald-400/80" />
                    Generated {formatTimestamp(data.generated_at)}
                  </span>
                  <span>Metrics refresh live over WebSocket</span>
                </div>
              </CardContent>
            </Card>
          </section>
        </div>
      ) : (
        !error && <Notice tone="info" title="Waiting for backend data">The dashboard response was empty. Check the AgentScope server logs.</Notice>
      )}
    </div>
  );
}
