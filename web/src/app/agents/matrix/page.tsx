"use client";

import Link from "next/link";
import { useMemo, useState } from "react";
import { Bot, GitCompareArrows, LayoutGrid, RefreshCw, Search, UserCog, X } from "lucide-react";
import { PageHeader } from "@/components/page-header";
import { EmptyState, ErrorBanner, Notice, Spinner } from "@/components/states";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { api } from "@/lib/api";
import { formatRelative, formatTimestamp } from "@/lib/format";
import { useLoader } from "@/lib/hooks";
import {
  DRIFT_KINDS,
  PERMISSION_STATES,
  agentStatusMeta,
  driftKindMeta,
  driftTriggerLabel,
  permissionStateMeta,
  shortHash,
} from "@/lib/identity";
import type { PermissionCell, PermissionDriftResponse, PermissionMatrix, PermissionSnapshot } from "@/lib/types";
import { cn } from "@/lib/utils";
import { useLiveRefresh } from "@/lib/ws";

interface MatrixBundle {
  matrix: PermissionMatrix;
  drift: PermissionDriftResponse;
}

function cellKey(agentId: string, serverId: string, tool: string): string {
  return `${agentId}\u0000${serverId}\u0000${tool}`;
}

function cellTooltip(cell: PermissionCell): string {
  const meta = permissionStateMeta(cell.state);
  const lines = [
    `${meta.label} — decision: ${cell.decision}`,
    `Rule: ${cell.rule || "—"}`,
    `Role: ${cell.role || "—"} · Policy mode: ${cell.policy_mode} · Policy version: ${cell.policy_version}`,
    "",
    cell.explanation,
    "",
    cell.conditions.length === 0 ? "Conditions: none" : "Conditions:",
  ];
  for (const c of cell.conditions) {
    lines.push(`- ${c.code}: ${c.description} (if unmet: ${c.effect_if_unmet})`);
  }
  return lines.join("\n");
}

function changeLabel(change?: string): string {
  switch (change) {
    case "agent_added":
      return "Agent added";
    case "agent_removed":
      return "Agent removed";
    case "tool_added":
      return "Tool added";
    case "tool_removed":
      return "Tool removed";
    case "cell_changed":
    case "":
    case undefined:
      return "Permission changed";
    default:
      return change;
  }
}

function SnapshotCard({ snapshot, defaultOpen }: { snapshot: PermissionSnapshot; defaultOpen: boolean }) {
  const changes = snapshot.changes ?? [];
  const counts = snapshot.counts ?? {};
  return (
    <Card aria-label={`Permission snapshot ${snapshot.id}`} className="mb-4">
      <CardHeader className="gap-3">
        <div className="flex flex-col gap-2 sm:flex-row sm:items-start sm:justify-between">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <span className="inline-flex items-center gap-1.5 rounded-md border border-violet-500/25 bg-violet-500/10 px-2 py-0.5 text-[11px] font-medium text-violet-200">
                {driftTriggerLabel(snapshot.trigger)}
              </span>
              <span className="font-mono text-[10px] text-slate-500">{snapshot.id}</span>
            </div>
            <div className="mt-2 flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-slate-400">
              <span title={formatTimestamp(snapshot.created_at)}>{formatTimestamp(snapshot.created_at)} ({formatRelative(snapshot.created_at)})</span>
              <span className="inline-flex items-center gap-1">
                <UserCog className="size-3.5 text-slate-500" />
                {snapshot.actor_name || snapshot.actor_id || "system"}
                {snapshot.actor_id && snapshot.actor_id !== snapshot.actor_name && (
                  <span className="font-mono text-[10px] text-slate-500">id: {snapshot.actor_id}</span>
                )}
              </span>
              <span>
                Policy <span className="font-mono text-slate-300" title={snapshot.policy_version}>{shortHash(snapshot.policy_version)}</span>
                {snapshot.previous_policy_version ? (
                  <>
                    {" "}
                    from <span className="font-mono text-slate-500" title={snapshot.previous_policy_version}>{shortHash(snapshot.previous_policy_version)}</span>
                  </>
                ) : (
                  " (no previous snapshot)"
                )}{" "}
                · mode <span className="font-mono text-slate-300">{snapshot.policy_mode}</span>
              </span>
            </div>
          </div>
          <div className="flex shrink-0 flex-wrap gap-1.5">
            {DRIFT_KINDS.map((kind) => {
              const meta = driftKindMeta(kind);
              return (
                <span key={kind} className={cn("inline-flex items-center gap-1 rounded-md border px-2 py-0.5 text-[10px] font-medium", meta.tone)}>
                  {meta.label}: {counts[kind] ?? 0}
                </span>
              );
            })}
            <span className="inline-flex items-center rounded-md border border-border bg-[#0a1018] px-2 py-0.5 text-[10px] font-medium text-slate-300">
              Total: {counts.total ?? changes.length}
            </span>
          </div>
        </div>
      </CardHeader>
      <CardContent>
        {changes.length === 0 ? (
          <div className="rounded-lg border border-dashed border-border px-4 py-5 text-center text-xs text-slate-500">No permission changes compared with the previous snapshot.</div>
        ) : (
          <details open={defaultOpen} className="group">
            <summary className="cursor-pointer select-none text-xs font-medium text-cyan-300 outline-none hover:text-cyan-200 focus-visible:ring-2 focus-visible:ring-ring/60">
              {changes.length} {changes.length === 1 ? "change" : "changes"} in this snapshot
            </summary>
            <div className="mt-3 overflow-x-auto rounded-lg border border-border">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Change</TableHead>
                    <TableHead>Scope</TableHead>
                    <TableHead>Previous</TableHead>
                    <TableHead>New</TableHead>
                    <TableHead>Rule</TableHead>
                    <TableHead>Explanation</TableHead>
                    <TableHead>Policy</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {changes.map((change, index) => {
                    const meta = driftKindMeta(change.kind);
                    return (
                      <TableRow key={`${change.kind}-${change.agent_id ?? ""}-${change.tool ?? ""}-${index}`}>
                        <TableCell>
                          <span className={cn("inline-flex items-center gap-1.5 whitespace-nowrap rounded-md border px-2 py-0.5 text-[11px] font-medium", meta.tone)}>
                            <span className={cn("size-1.5 rounded-full", meta.dot)} aria-hidden="true" />
                            {meta.label}
                          </span>
                        </TableCell>
                        <TableCell>
                          <div className="text-xs text-slate-200">{change.agent_name || change.agent_id || (change.kind === "unknown" ? "Inventory / registry" : "—")}</div>
                          {(change.tool || change.server_id) && (
                            <div className="font-mono text-[10px] text-slate-500">
                              {change.tool || "—"}
                              {change.server_id ? ` · ${change.server_id}` : ""}
                            </div>
                          )}
                          {change.change && <div className="text-[10px] text-slate-500">{changeLabel(change.change)}</div>}
                        </TableCell>
                        <TableCell className="font-mono text-[11px] text-slate-400">
                          {change.previous_state ? (
                            <>
                              {change.previous_state}
                              {change.previous_decision ? <span className="block text-[10px] text-slate-500">{change.previous_decision}</span> : null}
                            </>
                          ) : (
                            "—"
                          )}
                        </TableCell>
                        <TableCell className="font-mono text-[11px] text-slate-200">
                          {change.new_state ? (
                            <>
                              {change.new_state}
                              {change.new_decision ? <span className="block text-[10px] text-slate-500">{change.new_decision}</span> : null}
                            </>
                          ) : (
                            "—"
                          )}
                        </TableCell>
                        <TableCell className="max-w-[200px] break-words font-mono text-[10px] text-slate-400" title={change.rule}>
                          {change.rule || "—"}
                        </TableCell>
                        <TableCell className="max-w-[360px] text-xs leading-relaxed text-slate-300">{change.explanation}</TableCell>
                        <TableCell className="whitespace-nowrap font-mono text-[10px] text-slate-500" title={change.policy_version}>
                          {shortHash(change.policy_version)}
                        </TableCell>
                      </TableRow>
                    );
                  })}
                </TableBody>
              </Table>
            </div>
          </details>
        )}
      </CardContent>
    </Card>
  );
}

export default function PermissionMatrixPage() {
  const { data, error, loading, refreshing, reload, retry } = useLoader<MatrixBundle>(
    async (signal) => {
      const [matrix, drift] = await Promise.all([api.permissionMatrix(signal), api.permissionDrift(20, signal)]);
      return { matrix, drift };
    },
    [],
    { intervalMs: 30000 },
  );
  useLiveRefresh(reload, ["permission.updated", "agent.updated", "policy.updated", "inventory.updated"], 500);

  const [toolSearch, setToolSearch] = useState("");

  const matrix = data?.matrix;
  const agents = matrix?.agents ?? [];
  const tools = matrix?.tools ?? [];

  const cellsByKey = useMemo(() => {
    const map = new Map<string, PermissionCell>();
    for (const cell of matrix?.cells ?? []) {
      map.set(cellKey(cell.agent_id, cell.server_id, cell.tool), cell);
    }
    return map;
  }, [matrix]);

  const visibleTools = useMemo(() => {
    const q = toolSearch.trim().toLowerCase();
    if (!q) return tools;
    return tools.filter((tool) => [tool.name, tool.server_id, tool.server_name ?? "", tool.description ?? "", tool.destination ?? ""].join(" ").toLowerCase().includes(q));
  }, [tools, toolSearch]);

  const snapshots = data?.drift.items ?? [];

  return (
    <div>
      <PageHeader
        kicker="Permission intelligence"
        icon={LayoutGrid}
        title="Permission matrix"
        description="Effective permissions for every registered agent and tool row, computed from the active policy and the server-side agent registry. Nothing here calls an upstream tool."
        actions={
          <>
            <Button variant="outline" size="sm" onClick={reload} disabled={refreshing || loading} aria-label="Refresh permission matrix">
              <RefreshCw className={refreshing ? "animate-spin" : ""} />
              Refresh
            </Button>
            <Button variant="secondary" size="sm" asChild>
              <Link href="/agents">
                <Bot />
                Manage agents
              </Link>
            </Button>
          </>
        }
      />

      {error && <ErrorBanner message={error} title={data ? "Permission refresh failed" : "Could not load permissions"} onRetry={retry} className="mb-4" />}

      {loading && !data ? (
        <div className="flex items-center justify-center gap-2 py-20 text-xs text-slate-400">
          <Spinner className="size-4 text-cyan-300" />
          Computing permission matrix…
        </div>
      ) : (
        <Tabs defaultValue="matrix">
          <TabsList>
            <TabsTrigger value="matrix">Matrix</TabsTrigger>
            <TabsTrigger value="drift">
              <GitCompareArrows />
              Drift history
            </TabsTrigger>
          </TabsList>

          <TabsContent value="matrix">
            {matrix && (
              <>
                <div className="mb-4 grid grid-cols-2 gap-3 lg:grid-cols-5">
                  {PERMISSION_STATES.map((state) => {
                    const meta = permissionStateMeta(state.value);
                    return (
                      <div key={state.value} className="rounded-xl border border-border bg-card p-4" title={state.description}>
                        <div className="flex items-center gap-2 text-[10px] font-semibold uppercase tracking-[0.14em] text-slate-500">
                          <span className={cn("size-1.5 rounded-full", meta.dot)} aria-hidden="true" />
                          {state.label}
                        </div>
                        <div className="mt-2 font-mono text-2xl font-semibold text-white">{matrix.summary[state.value] ?? 0}</div>
                        <div className="mt-1 text-[11px] leading-snug text-slate-500">{state.description}</div>
                      </div>
                    );
                  })}
                </div>

                <Card>
                  <CardHeader className="gap-3">
                    <div className="flex flex-col gap-2 sm:flex-row sm:items-start sm:justify-between">
                      <div>
                        <CardTitle>Registered agents × inventory tools</CardTitle>
                        <CardDescription className="mt-1">
                          {agents.length} {agents.length === 1 ? "agent" : "agents"} × {tools.length} {tools.length === 1 ? "tool" : "tools"} ={" "}
                          {matrix.cells.length} cells. Policy version{" "}
                          <span className="font-mono text-slate-300" title={matrix.policy_version}>
                            {shortHash(matrix.policy_version)}
                          </span>{" "}
                          · mode <span className="font-mono text-slate-300">{matrix.policy_mode}</span> · generated {formatTimestamp(matrix.generated_at)}
                        </CardDescription>
                      </div>
                      <div className="relative w-full sm:w-64">
                        <Search className="pointer-events-none absolute left-3 top-1/2 size-4 -translate-y-1/2 text-slate-500" />
                        <Input value={toolSearch} onChange={(event) => setToolSearch(event.target.value)} placeholder="Filter tools…" className="pl-9 pr-9" aria-label="Filter matrix tools" />
                        {toolSearch && (
                          <button type="button" onClick={() => setToolSearch("")} aria-label="Clear tool filter" className="absolute right-2.5 top-1/2 -translate-y-1/2 cursor-pointer rounded p-1 text-slate-500 hover:text-slate-200">
                            <X className="size-3.5" />
                          </button>
                        )}
                      </div>
                    </div>
                    <p className="text-[11px] text-slate-500">
                      Hover or focus a cell for the policy explanation, matching rule, conditions, and policy version. Conditional cells need runtime values such as
                      arguments or session state that are not available without a call, so they are never reported as unconditional.
                    </p>
                  </CardHeader>
                  <CardContent>
                    {agents.length === 0 ? (
                      <EmptyState
                        icon={Bot}
                        title="No registered agents"
                        description="Register an agent to add a column to the permission matrix. Observed agents from traffic are not trusted identities and are not columns."
                        className="min-h-[220px]"
                        action={
                          <Button size="sm" asChild>
                            <Link href="/agents">
                              <Bot />
                              Register an agent
                            </Link>
                          </Button>
                        }
                      />
                    ) : tools.length === 0 ? (
                      <EmptyState icon={LayoutGrid} title="No inventory tools" description="Tool rows come from the configured and advertised inventory. Refresh the inventory or check server health." className="min-h-[200px]" />
                    ) : visibleTools.length === 0 ? (
                      <EmptyState icon={Search} title="No tools match this filter" description="Clear the tool filter to show every row." className="min-h-[180px]" />
                    ) : (
                      <div className="scrollbar-thin max-h-[70vh] overflow-auto rounded-lg border border-border">
                        <table className="w-full border-separate border-spacing-0 text-left text-xs">
                          <thead className="sticky top-0 z-30">
                            <tr>
                              <th scope="col" className="sticky left-0 top-0 z-40 min-w-[230px] border-b border-border bg-[#0b1119] px-3 py-3 text-[10px] font-semibold uppercase tracking-[0.12em] text-slate-400">
                                Tool / server
                              </th>
                              {agents.map((agent) => {
                                const statusMeta = agentStatusMeta(agent.status);
                                return (
                                  <th key={agent.id} scope="col" className="sticky top-0 z-30 min-w-[200px] border-b border-l border-border bg-[#0b1119] px-3 py-3 align-top">
                                    <div className="font-medium text-slate-100">{agent.name}</div>
                                    <div className="mt-1 flex flex-wrap items-center gap-1.5">
                                      <span className="rounded border border-violet-500/25 bg-violet-500/10 px-1.5 py-0.5 font-mono text-[10px] text-violet-200">{agent.role || "no role"}</span>
                                      <span className={cn("inline-flex items-center gap-1 rounded border px-1.5 py-0.5 text-[10px]", statusMeta.tone)}>
                                        <span className={cn("size-1.5 rounded-full", statusMeta.dot)} aria-hidden="true" />
                                        {!agent.enabled ? "Disabled" : statusMeta.label}
                                      </span>
                                    </div>
                                    <div className="mt-1 font-mono text-[10px] font-normal normal-case tracking-normal text-slate-500">{agent.id}</div>
                                  </th>
                                );
                              })}
                            </tr>
                          </thead>
                          <tbody>
                            {visibleTools.map((tool) => (
                              <tr key={`${tool.server_id}:${tool.name}`}>
                                <th scope="row" className="sticky left-0 z-20 min-w-[230px] border-b border-border/60 bg-[#080d14] px-3 py-2.5 align-top font-normal">
                                  <div className="font-mono text-[11px] text-slate-100">{tool.name}</div>
                                  <div className="mt-0.5 text-[10px] text-slate-500">
                                    {tool.server_name || tool.server_id} · {tool.server_id}
                                  </div>
                                  <div className="mt-1 flex flex-wrap items-center gap-1 text-[10px] text-slate-500">
                                    {tool.read_only && <span className="rounded border border-emerald-500/20 bg-emerald-500/[0.07] px-1.5 py-0.5 text-emerald-300/90">read-only</span>}
                                    {tool.owner_risk && <span className="rounded border border-border px-1.5 py-0.5">risk: {tool.owner_risk}</span>}
                                  </div>
                                </th>
                                {agents.map((agent) => {
                                  const cell = cellsByKey.get(cellKey(agent.id, tool.server_id, tool.name));
                                  if (!cell) {
                                    return (
                                      <td key={agent.id} className="border-b border-l border-border/50 px-3 py-2.5 align-top text-[11px] text-slate-600">
                                        —
                                      </td>
                                    );
                                  }
                                  const meta = permissionStateMeta(cell.state);
                                  const tooltip = cellTooltip(cell);
                                  return (
                                    <td key={agent.id} className={cn("border-b border-l border-border/50 px-2.5 py-2 align-top", !cell.agent_enabled && "bg-slate-900/20")}>
                                      <div
                                        tabIndex={0}
                                        title={tooltip}
                                        aria-label={`${cell.tool} for ${cell.agent_name}: ${meta.label}, decision ${cell.decision}. ${cell.explanation}`}
                                        data-testid="permission-cell"
                                        data-state={cell.state}
                                        className="group cursor-help rounded-lg border border-transparent p-1.5 outline-none transition-colors hover:border-border hover:bg-white/[0.025] focus-visible:border-cyan-400/40 focus-visible:ring-2 focus-visible:ring-ring/50"
                                      >
                                        <span className={cn("inline-flex items-center gap-1.5 whitespace-nowrap rounded-md border px-2 py-0.5 text-[11px] font-medium", meta.tone)}>
                                          <span className={cn("size-1.5 rounded-full", meta.dot)} aria-hidden="true" />
                                          {meta.label}
                                        </span>
                                        <div className="mt-1.5 font-mono text-[10px] text-slate-400">decision: {cell.decision}</div>
                                        <div className="mt-0.5 break-words font-mono text-[10px] text-slate-500">rule: {cell.rule || "—"}</div>
                                        {cell.conditions.length > 0 && (
                                          <div className="mt-1.5 flex flex-wrap gap-1">
                                            {cell.conditions.slice(0, 3).map((c) => (
                                              <span key={c.code} className="rounded border border-cyan-500/20 bg-cyan-500/[0.06] px-1.5 py-0.5 font-mono text-[9px] text-cyan-200/90">
                                                {c.code}
                                              </span>
                                            ))}
                                            {cell.conditions.length > 3 && <span className="text-[9px] text-slate-500">+{cell.conditions.length - 3} more</span>}
                                          </div>
                                        )}
                                      </div>
                                    </td>
                                  );
                                })}
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    )}
                    {agents.some((agent) => !agent.enabled) && (
                      <Notice tone="info" className="mt-4">
                        Disabled agents stay in the matrix so you can review their effective permissions, but authenticated requests from them are rejected with HTTP 403.
                      </Notice>
                    )}
                  </CardContent>
                </Card>
              </>
            )}
          </TabsContent>

          <TabsContent value="drift">
            {snapshots.length === 0 ? (
              <EmptyState
                icon={GitCompareArrows}
                title="No permission snapshots"
                description="Snapshots are recorded at startup and whenever the policy or a registered agent changes."
                className="min-h-[220px]"
              />
            ) : (
              <>
                <Notice tone="info" icon={GitCompareArrows} title="Versioned permission drift" className="mb-4">
                  Each snapshot stores the full matrix, the policy version, the trigger, the timestamp, and the authenticated operator when available. Changes are
                  computed from stored matrices only and never call upstream tools.
                </Notice>
                {snapshots.map((snapshot, index) => (
                  <SnapshotCard key={snapshot.id} snapshot={snapshot} defaultOpen={index === 0} />
                ))}
              </>
            )}
          </TabsContent>
        </Tabs>
      )}
    </div>
  );
}
