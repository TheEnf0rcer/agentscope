"use client";

import Link from "next/link";
import { useEffect, useMemo, useState } from "react";
import type { ColumnDef, Column, SortingState, PaginationState } from "@tanstack/react-table";
import {
  flexRender,
  getCoreRowModel,
  getPaginationRowModel,
  getSortedRowModel,
  useReactTable,
} from "@tanstack/react-table";
import {
  Activity,
  ArrowDown,
  ArrowUp,
  ArrowUpDown,
  ChevronLeft,
  ChevronRight,
  Download,
  ExternalLink,
  FileJson,
  FilterX,
  Network,
  RefreshCw,
  Search,
  ShieldCheck,
  X,
} from "lucide-react";
import { DecisionBadge, ResponseStatusBadge, RiskBadge, RiskIcon } from "@/components/badges";
import { EventTimeline } from "@/components/event-timeline";
import { JsonViewer } from "@/components/json-viewer";
import { PageHeader } from "@/components/page-header";
import { EmptyState, ErrorBanner, Notice, Spinner, TableSkeleton } from "@/components/states";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Sheet, SheetBody, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Skeleton } from "@/components/ui/skeleton";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { api, downloadExport, errorMessage } from "@/lib/api";
import { authorizationMeta, formatDuration, formatRelative, formatTime, formatTimestamp, RISK_ORDER } from "@/lib/format";
import { useDebouncedValue, useLoader, useUrlParam } from "@/lib/hooks";
import type { Decision, TrafficDetail, TrafficSummary } from "@/lib/types";
import { cn } from "@/lib/utils";
import { useLiveRefresh } from "@/lib/ws";

const COMMON_METHODS = [
  "tools/call",
  "tools/list",
  "resources/list",
  "resources/read",
  "resources/templates/list",
  "prompts/list",
  "prompts/get",
  "initialize",
  "notifications/initialized",
  "subscriptions/listen",
  "GET",
  "POST",
  "PUT",
  "PATCH",
  "DELETE",
];

const DECISION_OPTIONS: Array<{ value: string; label: string }> = [
  { value: "all", label: "All decisions" },
  { value: "allowed", label: "Allowed" },
  { value: "blocked", label: "Blocked" },
  { value: "observed", label: "Observed (shadow)" },
  { value: "pending", label: "Approval pending" },
  { value: "approved", label: "Approved" },
  { value: "rejected", label: "Rejected" },
  { value: "timeout", label: "Approval timeout" },
  { value: "cancelled", label: "Cancelled" },
  { value: "not_evaluated", label: "Not evaluated" },
];

function SortButton({ label, column }: { label: string; column: Column<TrafficSummary, unknown> }) {
  const sorted = column.getIsSorted();
  return (
    <button
      type="button"
      onClick={column.getToggleSortingHandler()}
      className="group inline-flex cursor-pointer items-center gap-1 text-inherit uppercase tracking-wider transition-colors hover:text-slate-200"
    >
      {label}
      {sorted === "asc" ? (
        <ArrowUp className="size-3 text-cyan-300" />
      ) : sorted === "desc" ? (
        <ArrowDown className="size-3 text-cyan-300" />
      ) : (
        <ArrowUpDown className="size-3 opacity-30 transition-opacity group-hover:opacity-70" />
      )}
    </button>
  );
}

function MetaItem({ label, children, className }: { label: string; children: React.ReactNode; className?: string }) {
  return (
    <div className={cn("min-w-0 rounded-lg border border-border/70 bg-[#080d14] px-3 py-2", className)}>
      <div className="text-[10px] font-medium uppercase tracking-[0.12em] text-slate-500">{label}</div>
      <div className="mt-1 break-words text-xs text-slate-200">{children}</div>
    </div>
  );
}

function HeaderTable({ headers, emptyLabel }: { headers?: Record<string, string>; emptyLabel: string }) {
  const entries = Object.entries(headers ?? {}).sort(([a], [b]) => a.localeCompare(b));
  if (entries.length === 0) {
    return <div className="rounded-lg border border-dashed border-border px-4 py-6 text-center text-xs text-slate-500">{emptyLabel}</div>;
  }
  return (
    <div className="overflow-hidden rounded-lg border border-border">
      <table className="w-full border-collapse text-left">
        <tbody>
          {entries.map(([key, value]) => (
            <tr key={key} className="border-b border-border/70 last:border-0">
              <td className="w-[34%] break-all bg-[#0a1018] px-3 py-2 align-top font-mono text-[11px] text-cyan-200/90">{key}</td>
              <td className="break-all px-3 py-2 font-mono text-[11px] text-slate-300">{value}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function DecisionCard({ decision }: { decision: Decision }) {
  return (
    <div className="rounded-lg border border-border bg-[#080d14] p-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-1.5">
          <DecisionBadge item={decision} />
          <RiskBadge risk={decision.risk} />
        </div>
        <span className="font-mono text-[10px] text-slate-500">{formatTimestamp(decision.timestamp)}</span>
      </div>
      <div className="mt-3 flex flex-wrap items-center gap-2">
        <span className="rounded-md border border-cyan-500/20 bg-cyan-500/[0.07] px-2 py-0.5 font-mono text-[11px] text-cyan-200">{decision.reason_code}</span>
        <span className="font-mono text-[10px] text-slate-500">{decision.id}</span>
      </div>
      <p className="mt-2.5 text-xs leading-relaxed text-slate-300">{decision.explanation}</p>
      <div className="mt-3 grid grid-cols-2 gap-2 text-[11px] sm:grid-cols-3">
        <div className="rounded-md border border-border/60 bg-[#060a10] px-2.5 py-2">
          <div className="text-[9px] font-medium uppercase tracking-wider text-slate-500">Rule</div>
          <div className="mt-0.5 break-all font-mono text-[10px] text-slate-300">{decision.rule || "—"}</div>
        </div>
        <div className="rounded-md border border-border/60 bg-[#060a10] px-2.5 py-2">
          <div className="text-[9px] font-medium uppercase tracking-wider text-slate-500">Mode / effect</div>
          <div className="mt-0.5 font-mono text-[10px] text-slate-300">
            {decision.mode} · {decision.effect}
          </div>
        </div>
        <div className="rounded-md border border-border/60 bg-[#060a10] px-2.5 py-2">
          <div className="text-[9px] font-medium uppercase tracking-wider text-slate-500">Applied</div>
          <div className="mt-0.5 font-mono text-[10px] text-slate-300">
            {decision.action} · {decision.observed_only ? "observed" : decision.disposition}
          </div>
        </div>
      </div>
    </div>
  );
}

function TrafficInspector({ detail }: { detail: TrafficDetail }) {
  const toolMeta = detail.tool_metadata ?? {};
  const permissions = Array.isArray(toolMeta.declared_permissions) ? (toolMeta.declared_permissions as string[]) : [];
  const authState = detail.tool?.authorization?.state;
  const auth = authorizationMeta(authState);
  const decisions = detail.decisions ?? [];
  const events = detail.events ?? [];

  return (
    <>
      <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-4">
        <MetaItem label="Duration">
          <span className="font-mono">{formatDuration(detail.duration_ms)}</span>
          {detail.streamed && <span className="ml-1.5 rounded border border-cyan-500/25 bg-cyan-500/10 px-1.5 py-0.5 text-[9px] text-cyan-200">SSE</span>}
        </MetaItem>
        <MetaItem label="HTTP status">
          <span className="font-mono">{detail.http_status || "—"}</span>
          {detail.upstream_status ? <span className="ml-1 text-[10px] text-slate-500">upstream {detail.upstream_status}</span> : null}
        </MetaItem>
        <MetaItem label="Transport">
          <span className="font-mono text-[11px]">{detail.transport}</span>
        </MetaItem>
        <MetaItem label="Role / Mode">
          <span>{detail.role || "—"}</span>
          {detail.policy_mode ? <span className="ml-1.5 text-[10px] text-slate-500">· {detail.policy_mode}</span> : null}
        </MetaItem>
        <MetaItem label="Session" className="col-span-2 sm:col-span-1">
          <span className="font-mono text-[11px]">{detail.session_id}</span>
        </MetaItem>
        <MetaItem label="Agent">
          <span className="break-all">{detail.agent_id || "—"}</span>
        </MetaItem>
        <MetaItem label="Server">
          <span className="break-all">{detail.server_name || detail.server_id}</span>
        </MetaItem>
        <MetaItem label="Protocol / RPC id">
          <span className="font-mono text-[11px]">{detail.protocol_version || "—"}</span>
          {detail.jsonrpc_id ? <span className="ml-1.5 text-[10px] text-slate-500">id {detail.jsonrpc_id}</span> : null}
        </MetaItem>
        <MetaItem label="Trace" className="col-span-2">
          <span className="break-all font-mono text-[10px] text-slate-300">{detail.trace_id || "—"}</span>
          {detail.trace_id && (
            <Link
              href={`/graph?trace=${encodeURIComponent(detail.trace_id)}`}
              className="ml-2 inline-flex items-center gap-1 text-[10px] font-medium text-cyan-300 hover:text-cyan-100 hover:underline"
            >
              Open graph <ExternalLink className="size-3" />
            </Link>
          )}
        </MetaItem>
        <MetaItem label="Started" className="col-span-2">
          <span className="font-mono text-[11px]">{formatTimestamp(detail.timestamp)}</span>
          {detail.completed_at && <span className="ml-2 text-[10px] text-slate-500">completed {formatTimestamp(detail.completed_at)}</span>}
        </MetaItem>
      </div>

      {detail.error && (
        <div className="mt-3 rounded-lg border border-red-500/25 bg-red-500/[0.07] px-3.5 py-2.5 text-xs leading-relaxed text-red-200">
          <span className="font-medium">Error:</span> {detail.error}
        </div>
      )}
      {detail.capture_truncated && (
        <Notice tone="warning" className="mt-3 py-2.5" title="Captured payload was truncated">
          The configured capture size limit was reached. The upstream response was delivered in full.
        </Notice>
      )}

      <div className="mt-4 rounded-lg border border-border bg-[#080d14] p-3.5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
            <ShieldCheck className="size-3.5 text-cyan-300" />
            Tool metadata
          </div>
          {authState && (
            <span className={cn("inline-flex items-center gap-1.5 rounded-md border px-2 py-0.5 text-[10px] font-medium", auth.tone)}>
              <span className={cn("size-1.5 rounded-full", auth.dot)} />
              Authorization {auth.label.toLowerCase()}
              {detail.tool?.authorization?.roles?.length ? (
                <span className="font-normal opacity-75">· {detail.tool.authorization.roles.join(", ")}</span>
              ) : null}
            </span>
          )}
        </div>
        {detail.tool_name ? (
          <>
            <div className="mt-2.5 grid grid-cols-2 gap-2 text-[11px] sm:grid-cols-4">
              <div>
                <div className="text-[9px] uppercase tracking-wider text-slate-500">Destination</div>
                <div className="mt-0.5 font-mono text-slate-300">{String(toolMeta.destination ?? detail.tool?.destination ?? "—")}</div>
              </div>
              <div>
                <div className="text-[9px] uppercase tracking-wider text-slate-500">Read only</div>
                <div className="mt-0.5 text-slate-300">{toolMeta.read_only === true || detail.tool?.read_only ? "Yes" : "No"}</div>
              </div>
              <div>
                <div className="text-[9px] uppercase tracking-wider text-slate-500">Owner risk</div>
                <div className="mt-0.5">
                  <RiskBadge risk={String(toolMeta.owner_risk ?? detail.tool?.owner_risk ?? detail.risk ?? "")} />
                </div>
              </div>
              <div>
                <div className="text-[9px] uppercase tracking-wider text-slate-500">Memory</div>
                <div className="mt-0.5 font-mono text-slate-300">{detail.tool?.memory_integration || "—"}</div>
              </div>
            </div>
            {permissions.length > 0 && (
              <div className="mt-2.5 flex flex-wrap items-center gap-1.5">
                <span className="text-[9px] uppercase tracking-wider text-slate-500">Declared permissions</span>
                {permissions.map((perm) => (
                  <span key={perm} className="rounded border border-border bg-[#0b121b] px-1.5 py-0.5 font-mono text-[10px] text-slate-300">
                    {perm}
                  </span>
                ))}
              </div>
            )}
            {detail.tool?.description && <p className="mt-2.5 text-[11px] leading-relaxed text-slate-500">{detail.tool.description}</p>}
          </>
        ) : (
          <p className="mt-2 text-[11px] leading-relaxed text-slate-500">
            This method is recorded for observability. Policy decisions are attached to tool calls only.
          </p>
        )}
      </div>

      <Tabs defaultValue="request" className="mt-4">
        <TabsList className="w-full justify-start overflow-x-auto">
          <TabsTrigger value="request">
            <FileJson />
            Request
          </TabsTrigger>
          <TabsTrigger value="response">
            <Network />
            Response
          </TabsTrigger>
          <TabsTrigger value="headers">Headers</TabsTrigger>
          <TabsTrigger value="policy">
            Policy
            <span className="rounded bg-black/25 px-1.5 font-mono text-[10px]">{decisions.length}</span>
          </TabsTrigger>
          <TabsTrigger value="events">
            Events
            <span className="rounded bg-black/25 px-1.5 font-mono text-[10px]">{events.length}</span>
          </TabsTrigger>
        </TabsList>

        <TabsContent value="request">
          <JsonViewer value={detail.request_json} maxHeight={540} emptyLabel="No request payload was captured." />
        </TabsContent>

        <TabsContent value="response">
          <JsonViewer value={detail.response_json} maxHeight={540} emptyLabel="No response payload was captured." />
        </TabsContent>

        <TabsContent value="headers" className="space-y-4">
          <div>
            <div className="mb-2 flex items-center justify-between">
              <h4 className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">Request headers</h4>
              <span className="text-[10px] text-slate-600">Redacted at capture time</span>
            </div>
            <HeaderTable headers={detail.request_headers} emptyLabel="No request headers captured." />
          </div>
          <div>
            <h4 className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-slate-400">Response headers</h4>
            <HeaderTable headers={detail.response_headers} emptyLabel="No upstream response headers captured." />
          </div>
        </TabsContent>

        <TabsContent value="policy" className="space-y-3">
          {decisions.length === 0 ? (
            <EmptyState icon={ShieldCheck} title="Policy was not evaluated" description="This JSON-RPC method is forwarded and recorded without a tool policy decision." className="py-9" />
          ) : (
            decisions.map((decision) => <DecisionCard key={decision.id} decision={decision} />)
          )}
        </TabsContent>

        <TabsContent value="events" className="space-y-3">
          {detail.trace_id && (
            <div className="flex items-center justify-between rounded-lg border border-border bg-[#080d14] px-3 py-2">
              <span className="text-[11px] text-slate-400">Related execution trace</span>
              <Link
                href={`/graph?trace=${encodeURIComponent(detail.trace_id)}`}
                className="inline-flex items-center gap-1.5 text-[11px] font-medium text-cyan-300 hover:text-cyan-100 hover:underline"
              >
                Open execution graph
                <ExternalLink className="size-3" />
              </Link>
            </div>
          )}
          <EventTimeline events={events} startTime={detail.timestamp} emptyLabel="No execution events are linked to this traffic." />
        </TabsContent>
      </Tabs>
    </>
  );
}

function InspectorSkeleton() {
  return (
    <div className="space-y-4">
      <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-4">
        {Array.from({ length: 8 }).map((_, i) => (
          <div key={i} className="rounded-lg border border-border/70 bg-[#080d14] px-3 py-2.5">
            <Skeleton className="h-2.5 w-16" />
            <Skeleton className="mt-2 h-4 w-20" />
          </div>
        ))}
      </div>
      <Skeleton className="h-24 w-full" />
      <Skeleton className="h-8 w-full max-w-sm" />
      <Skeleton className="h-72 w-full" />
    </div>
  );
}

export default function TrafficPage() {
  const [searchInput, setSearchInput] = useState("");
  const debouncedSearch = useDebouncedValue(searchInput, 350);
  const [decisionFilter, setDecisionFilter] = useState("all");
  const [riskFilter, setRiskFilter] = useState("all");
  const [methodFilter, setMethodFilter] = useState("all");
  const [sorting, setSorting] = useState<SortingState>([{ id: "timestamp", desc: true }]);
  const [pagination, setPagination] = useState<PaginationState>({ pageIndex: 0, pageSize: 15 });
  const [exporting, setExporting] = useState(false);
  const [exportError, setExportError] = useState<string | null>(null);

  const [trafficParam, setTrafficParam] = useUrlParam("traffic");
  const [agentParam, setAgentParam] = useUrlParam("agent");
  const [selectedId, setSelectedId] = useState<string | null>(null);

  const query = useMemo(
    () => ({
      q: debouncedSearch.trim() || undefined,
      decision: decisionFilter !== "all" ? decisionFilter : undefined,
      risk: riskFilter !== "all" ? riskFilter : undefined,
      method: methodFilter !== "all" ? methodFilter : undefined,
      agent: agentParam || undefined,
      limit: 200,
    }),
    [debouncedSearch, decisionFilter, riskFilter, methodFilter, agentParam],
  );

  const { data, error, loading, refreshing, reload, retry } = useLoader(
    (signal) => api.traffic(query, signal),
    [query.q, query.decision, query.risk, query.method, query.agent],
    { intervalMs: 30000 },
  );

  const items = useMemo(() => data?.items ?? [], [data]);
  const total = data?.total ?? items.length;

  useLiveRefresh(reload, ["traffic.created", "traffic.updated", "decision.created", "approval.updated"], 450);

  useEffect(() => {
    setSelectedId(trafficParam ? trafficParam : null);
  }, [trafficParam]);

  useEffect(() => {
    setPagination((prev) => ({ ...prev, pageIndex: 0 }));
  }, [debouncedSearch, decisionFilter, riskFilter, methodFilter, agentParam]);

  const openDetail = (id: string) => {
    setSelectedId(id);
    setTrafficParam(id);
  };
  const closeDetail = (open: boolean) => {
    if (open) return;
    setSelectedId(null);
    setTrafficParam("");
  };

  const [detail, setDetail] = useState<TrafficDetail | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [detailError, setDetailError] = useState<string | null>(null);
  const [detailTick, setDetailTick] = useState(0);

  useEffect(() => {
    if (!selectedId) {
      setDetail(null);
      setDetailError(null);
      setDetailLoading(false);
      return;
    }
    let cancelled = false;
    const controller = new AbortController();
    setDetail(null);
    setDetailError(null);
    setDetailLoading(true);
    api
      .trafficDetail(selectedId, controller.signal)
      .then((result) => {
        if (cancelled) return;
        setDetail(result);
        setDetailLoading(false);
      })
      .catch((err) => {
        if (cancelled || (err as Error)?.name === "AbortError") return;
        setDetailError(errorMessage(err));
        setDetailLoading(false);
      });
    return () => {
      cancelled = true;
      controller.abort();
    };
  }, [selectedId, detailTick]);

  useLiveRefresh(
    () => {
      if (selectedId) setDetailTick((tick) => tick + 1);
    },
    ["traffic.updated", "approval.updated", "decision.created"],
    500,
  );

  const selectedSummary = useMemo(() => items.find((item) => item.id === selectedId) ?? null, [items, selectedId]);

  const methodOptions = useMemo(() => {
    const observed = items.map((item) => item.method).filter(Boolean);
    return Array.from(new Set([...COMMON_METHODS, ...observed])).sort((a, b) => a.localeCompare(b));
  }, [items]);

  const columns = useMemo<ColumnDef<TrafficSummary>[]>(
    () => [
      {
        id: "timestamp",
        accessorKey: "timestamp",
        header: ({ column }) => <SortButton label="Time" column={column as Column<TrafficSummary, unknown>} />,
        cell: ({ row }) => (
          <div title={formatTimestamp(row.original.timestamp)} className="whitespace-nowrap">
            <div className="font-mono text-[11px] text-slate-200">{formatTime(row.original.timestamp)}</div>
            <div className="mt-0.5 text-[10px] text-slate-500">{formatRelative(row.original.timestamp)}</div>
          </div>
        ),
      },
      {
        id: "session_id",
        accessorKey: "session_id",
        header: ({ column }) => <SortButton label="Session" column={column as Column<TrafficSummary, unknown>} />,
        cell: ({ row }) => (
          <span className="block max-w-[130px] truncate font-mono text-[11px] text-slate-400" title={row.original.session_id}>
            {row.original.session_id || "—"}
          </span>
        ),
      },
      {
        id: "agent_id",
        accessorKey: "agent_id",
        header: ({ column }) => <SortButton label="Agent" column={column as Column<TrafficSummary, unknown>} />,
        cell: ({ row }) => (
          <span className="block max-w-[130px] truncate text-xs text-slate-300" title={row.original.agent_id}>
            {row.original.agent_id || "—"}
          </span>
        ),
      },
      {
        id: "server_id",
        accessorKey: "server_id",
        header: "Server",
        enableSorting: false,
        cell: ({ row }) => (
          <div className="max-w-[140px]">
            <div className="truncate text-xs text-slate-300" title={row.original.server_name || row.original.server_id}>
              {row.original.server_name || row.original.server_id || "—"}
            </div>
            <div className="mt-0.5 truncate font-mono text-[10px] text-slate-500">{row.original.transport || "—"}</div>
          </div>
        ),
      },
      {
        id: "method",
        accessorKey: "method",
        header: "Method",
        enableSorting: false,
        cell: ({ row }) => (
          <span className="inline-flex whitespace-nowrap rounded-md border border-border bg-[#0c141e] px-1.5 py-0.5 font-mono text-[10px] text-slate-300">{row.original.method || "—"}</span>
        ),
      },
      {
        id: "tool_name",
        accessorKey: "tool_name",
        header: ({ column }) => <SortButton label="Tool" column={column as Column<TrafficSummary, unknown>} />,
        cell: ({ row }) => (
          <span className="block max-w-[200px] truncate font-mono text-xs font-medium text-cyan-200" title={row.original.tool_name}>
            {row.original.tool_name || <span className="font-sans font-normal text-slate-600">—</span>}
          </span>
        ),
      },
      {
        id: "duration_ms",
        accessorKey: "duration_ms",
        header: ({ column }) => <SortButton label="Duration" column={column as Column<TrafficSummary, unknown>} />,
        cell: ({ row }) => <span className="whitespace-nowrap font-mono text-[11px] text-slate-400">{formatDuration(row.original.duration_ms)}</span>,
      },
      {
        id: "response_status",
        accessorKey: "response_status",
        header: ({ column }) => <SortButton label="Status" column={column as Column<TrafficSummary, unknown>} />,
        cell: ({ row }) => <ResponseStatusBadge status={row.original.response_status} />,
      },
      {
        id: "policy",
        header: "Policy decision",
        enableSorting: false,
        cell: ({ row }) => <DecisionBadge item={row.original} />,
      },
      {
        id: "risk",
        accessorFn: (row) => RISK_ORDER[row.risk ?? ""] ?? 0,
        header: ({ column }) => <SortButton label="Risk" column={column as Column<TrafficSummary, unknown>} />,
        cell: ({ row }) => (
          <span className="inline-flex items-center gap-1.5">
            {row.original.risk && (row.original.risk === "high" || row.original.risk === "critical") ? <RiskIcon risk={row.original.risk} /> : null}
            <RiskBadge risk={row.original.risk} />
          </span>
        ),
      },
    ],
    [],
  );

  const table = useReactTable({
    data: items,
    columns,
    state: { sorting, pagination },
    onSortingChange: setSorting,
    onPaginationChange: setPagination,
    getCoreRowModel: getCoreRowModel(),
    getSortedRowModel: getSortedRowModel(),
    getPaginationRowModel: getPaginationRowModel(),
    autoResetPageIndex: false,
  });

  const pageCount = table.getPageCount();
  useEffect(() => {
    if (pageCount > 0 && pagination.pageIndex >= pageCount) {
      setPagination((prev) => ({ ...prev, pageIndex: Math.max(0, pageCount - 1) }));
    }
  }, [pageCount, pagination.pageIndex]);

  const filtersActive = Boolean(searchInput || decisionFilter !== "all" || riskFilter !== "all" || methodFilter !== "all");
  const clearFilters = () => {
    setSearchInput("");
    setDecisionFilter("all");
    setRiskFilter("all");
    setMethodFilter("all");
  };

  const handleExport = async () => {
    setExporting(true);
    setExportError(null);
    try {
      await downloadExport(
        "/api/v1/traffic/export",
        {
          format: "json",
          q: query.q,
          decision: query.decision,
          risk: query.risk,
          method: query.method,
          agent: query.agent,
        },
        `agentscope-traffic-${new Date().toISOString().replace(/[:.]/g, "-")}.json`,
      );
    } catch (err) {
      setExportError(errorMessage(err));
    } finally {
      setExporting(false);
    }
  };

  const pageRows = table.getRowModel().rows;
  const loaded = items.length;
  const rangeStart = loaded === 0 ? 0 : pagination.pageIndex * pagination.pageSize + 1;
  const rangeEnd = Math.min(loaded, (pagination.pageIndex + 1) * pagination.pageSize);
  const headerTitle = detail?.tool_name || selectedSummary?.tool_name || detail?.method || selectedSummary?.method || "Traffic detail";
  const headerDescription = detail
    ? `${detail.method} · ${detail.server_name || detail.server_id} · ${formatTimestamp(detail.timestamp)}`
    : selectedSummary
      ? `${selectedSummary.method} · ${selectedSummary.server_name || selectedSummary.server_id} · ${formatTimestamp(selectedSummary.timestamp)}`
      : "Loading captured request and response…";
  const headerDecisionSource = detail ?? selectedSummary;

  return (
    <div>
      <PageHeader
        kicker="Inspect"
        icon={Activity}
        title="Traffic inspector"
        description="Every MCP JSON-RPC message and configured HTTP tool call that passed through AgentScope. Bodies, headers and exports are redacted before storage."
        actions={
          <>
            <Button variant="outline" size="sm" onClick={reload} disabled={refreshing || loading}>
              <RefreshCw className={refreshing ? "animate-spin" : ""} />
              Refresh
            </Button>
            <Button size="sm" onClick={() => void handleExport()} disabled={exporting}>
              {exporting ? <Spinner /> : <Download />}
              Export JSON
            </Button>
          </>
        }
      />

      {exportError && <ErrorBanner message={exportError} title="Export failed" className="mb-4" />}
      {error && <ErrorBanner message={error} title={data ? "Traffic refresh failed" : "Could not load traffic"} onRetry={retry} className="mb-4" />}
      {agentParam && (
        <Notice
          tone="info"
          title="Filtered to one agent"
          className="mb-4"
          action={
            <Button variant="outline" size="sm" onClick={() => setAgentParam("")}>
              Clear agent filter
            </Button>
          }
        >
          Showing traffic captured for agent <span className="font-mono">{agentParam}</span>.
        </Notice>
      )}

      <Card className="mb-4">
        <CardContent className="p-4">
          <div className="flex flex-col gap-3 xl:flex-row xl:items-center">
            <div className="relative min-w-0 flex-1">
              <Search className="pointer-events-none absolute left-3 top-1/2 size-4 -translate-y-1/2 text-slate-500" />
              <Input
                value={searchInput}
                onChange={(event) => setSearchInput(event.target.value)}
                placeholder="Search tool, method, agent, session, server, trace id…"
                className="pl-9 pr-9"
                aria-label="Search traffic"
              />
              {searchInput && (
                <button
                  type="button"
                  onClick={() => setSearchInput("")}
                  className="absolute right-2.5 top-1/2 -translate-y-1/2 cursor-pointer rounded p-1 text-slate-500 hover:text-slate-200"
                  aria-label="Clear search"
                >
                  <X className="size-3.5" />
                </button>
              )}
            </div>
            <div className="grid grid-cols-1 gap-2 min-[420px]:grid-cols-3 xl:flex xl:items-center">
              <Select value={methodFilter} onValueChange={setMethodFilter}>
                <SelectTrigger className="w-full xl:w-[165px]" aria-label="Filter by method">
                  <SelectValue placeholder="All methods" />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">All methods</SelectItem>
                  {methodOptions.map((method) => (
                    <SelectItem key={method} value={method} className="font-mono text-xs">
                      {method}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              <Select value={decisionFilter} onValueChange={setDecisionFilter}>
                <SelectTrigger className="w-full xl:w-[175px]" aria-label="Filter by policy decision">
                  <SelectValue placeholder="All decisions" />
                </SelectTrigger>
                <SelectContent>
                  {DECISION_OPTIONS.map((option) => (
                    <SelectItem key={option.value} value={option.value}>
                      {option.label}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              <Select value={riskFilter} onValueChange={setRiskFilter}>
                <SelectTrigger className="w-full xl:w-[140px]" aria-label="Filter by risk">
                  <SelectValue placeholder="All risk" />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">All risk</SelectItem>
                  <SelectItem value="critical">Critical</SelectItem>
                  <SelectItem value="high">High</SelectItem>
                  <SelectItem value="medium">Medium</SelectItem>
                  <SelectItem value="low">Low</SelectItem>
                </SelectContent>
              </Select>
            </div>
            {filtersActive && (
              <Button variant="ghost" size="sm" onClick={clearFilters} className="shrink-0">
                <FilterX />
                Clear filters
              </Button>
            )}
          </div>
          <div className="mt-3 flex flex-wrap items-center gap-x-4 gap-y-1 text-[11px] text-slate-500">
            <span>
              <span className="font-mono text-slate-300">{loaded}</span> loaded
              {total !== loaded ? (
                <>
                  {" "}
                  of <span className="font-mono text-slate-300">{total}</span> matches
                </>
              ) : (
                " calls"
              )}
            </span>
            {filtersActive && <span className="text-cyan-300/80">Filters applied · export uses the same filters</span>}
            <span className="ml-auto hidden items-center gap-1.5 sm:inline-flex">
              <span className="size-1.5 rounded-full bg-cyan-400/80" />
              New and updated calls stream in live
            </span>
          </div>
        </CardContent>
      </Card>

      {loading && !data ? (
        <TableSkeleton rows={8} />
      ) : data ? (
        <Card className="overflow-hidden">
          {pageRows.length === 0 ? (
            <CardContent className="p-5">
              <EmptyState
                icon={Activity}
                title={filtersActive ? "No calls match these filters" : "No traffic captured yet"}
                description={
                  filtersActive
                    ? "Try a wider search or clear the active filters."
                    : "Send an MCP request through /mcp/{server_id} or invoke a configured HTTP tool. Calls appear here in real time."
                }
                action={
                  filtersActive ? (
                    <Button variant="secondary" size="sm" onClick={clearFilters}>
                      <FilterX />
                      Clear filters
                    </Button>
                  ) : (
                    <Button variant="secondary" size="sm" asChild>
                      <Link href="/inventory">Open inventory</Link>
                    </Button>
                  )
                }
              />
            </CardContent>
          ) : (
            <>
              <Table className="min-w-[1080px]">
                <TableHeader>
                  {table.getHeaderGroups().map((headerGroup) => (
                    <TableRow key={headerGroup.id} className="hover:bg-transparent">
                      {headerGroup.headers.map((header) => (
                        <TableHead key={header.id} className="h-10">
                          {header.isPlaceholder ? null : flexRender(header.column.columnDef.header, header.getContext())}
                        </TableHead>
                      ))}
                    </TableRow>
                  ))}
                </TableHeader>
                <TableBody>
                  {pageRows.map((row) => (
                    <TableRow
                      key={row.id}
                      tabIndex={0}
                      onClick={() => openDetail(row.original.id)}
                      onKeyDown={(event) => {
                        if (event.key === "Enter" || event.key === " ") {
                          event.preventDefault();
                          openDetail(row.original.id);
                        }
                      }}
                      className="cursor-pointer outline-none focus-visible:bg-cyan-500/[0.06]"
                      aria-label={`Open traffic ${row.original.tool_name || row.original.method} from session ${row.original.session_id}`}
                    >
                      {row.getVisibleCells().map((cell) => (
                        <TableCell key={cell.id} className="py-2.5">
                          {flexRender(cell.column.columnDef.cell, cell.getContext())}
                        </TableCell>
                      ))}
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
              <div className="flex flex-col gap-3 border-t border-border bg-[#0a1018] px-5 py-3 sm:flex-row sm:items-center sm:justify-between">
                <div className="text-[11px] text-slate-500">
                  Showing <span className="font-mono text-slate-300">{rangeStart}</span>–<span className="font-mono text-slate-300">{rangeEnd}</span> of{" "}
                  <span className="font-mono text-slate-300">{loaded}</span>
                  {total !== loaded ? <span className="text-slate-600"> (latest {loaded} of {total} matches)</span> : null}
                </div>
                <div className="flex items-center gap-2">
                  <Button variant="outline" size="sm" onClick={() => table.previousPage()} disabled={!table.getCanPreviousPage()}>
                    <ChevronLeft />
                    Prev
                  </Button>
                  <span className="px-2 text-[11px] text-slate-500">
                    Page <span className="font-mono text-slate-300">{Math.min(pagination.pageIndex + 1, Math.max(pageCount, 1))}</span> of{" "}
                    <span className="font-mono text-slate-300">{Math.max(pageCount, 1)}</span>
                  </span>
                  <Button variant="outline" size="sm" onClick={() => table.nextPage()} disabled={!table.getCanNextPage()}>
                    Next
                    <ChevronRight />
                  </Button>
                </div>
              </div>
            </>
          )}
        </Card>
      ) : !error ? (
        <Notice tone="info" title="No traffic response">
          The backend returned an empty response. Check the AgentScope server logs.
        </Notice>
      ) : null}

      <Sheet open={Boolean(selectedId)} onOpenChange={closeDetail}>
        <SheetContent className="sm:max-w-[760px] lg:max-w-[880px]">
          <SheetHeader>
            <div className="flex flex-wrap items-center gap-1.5">
              {headerDecisionSource && <DecisionBadge item={headerDecisionSource} />}
              {headerDecisionSource && <RiskBadge risk={headerDecisionSource.risk} />}
              {headerDecisionSource?.response_status && <ResponseStatusBadge status={headerDecisionSource.response_status} />}
            </div>
            <SheetTitle className="mt-2.5 break-all font-mono text-[15px]">{headerTitle}</SheetTitle>
            <SheetDescription>{headerDescription}</SheetDescription>
          </SheetHeader>
          <SheetBody>
            {detailLoading && !detail ? (
              <InspectorSkeleton />
            ) : detailError ? (
              <ErrorBanner
                message={detailError}
                title="Could not load traffic detail"
                onRetry={() => setDetailTick((tick) => tick + 1)}
              />
            ) : detail ? (
              <TrafficInspector detail={detail} />
            ) : (
              <div className="space-y-3">
                <Skeleton className="h-6 w-40" />
                <Skeleton className="h-48 w-full" />
              </div>
            )}
          </SheetBody>
        </SheetContent>
      </Sheet>
    </div>
  );
}
