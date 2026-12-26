"use client";

import Link from "next/link";
import { useEffect, useMemo, useState } from "react";
import type { Column, ColumnDef, PaginationState, SortingState } from "@tanstack/react-table";
import { flexRender, getCoreRowModel, getPaginationRowModel, getSortedRowModel, useReactTable } from "@tanstack/react-table";
import {
  ArrowDown,
  ArrowUp,
  ArrowUpDown,
  Bug,
  ChevronLeft,
  ChevronRight,
  Download,
  FileJson,
  FileText,
  FilterX,
  FlaskConical,
  RefreshCw,
  Search,
  Wrench,
  X,
} from "lucide-react";
import { FindingStatusBadge, SeverityBadge } from "@/components/badges";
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
import { api, downloadExport, errorMessage } from "@/lib/api";
import { FINDING_STATUSES, findingStatusMeta, formatRelative, formatTimestamp, severityRank } from "@/lib/format";
import { useDebouncedValue, useLoader, useUrlParam } from "@/lib/hooks";
import type { Finding } from "@/lib/types";
import { cn } from "@/lib/utils";
import { useLiveRefresh } from "@/lib/ws";

const SEVERITY_OPTIONS = [
  { value: "all", label: "All severities" },
  { value: "critical", label: "Critical" },
  { value: "high", label: "High" },
  { value: "medium", label: "Medium" },
  { value: "low", label: "Low" },
];

const CONFIDENCE_ORDER: Record<string, number> = { high: 3, medium: 2, low: 1 };

function SortButton({ label, column }: { label: string; column: Column<Finding, unknown> }) {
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

function MetaTile({ label, children, className }: { label: string; children: React.ReactNode; className?: string }) {
  return (
    <div className={cn("min-w-0 rounded-lg border border-border/70 bg-[#080d14] px-3 py-2.5", className)}>
      <div className="text-[10px] font-medium uppercase tracking-[0.12em] text-slate-500">{label}</div>
      <div className="mt-1 break-words text-xs text-slate-200">{children}</div>
    </div>
  );
}

function FindingDetail({
  finding,
  changingStatus,
  statusError,
  onStatusChange,
}: {
  finding: Finding;
  changingStatus: boolean;
  statusError: string | null;
  onStatusChange: (status: string) => void;
}) {
  const statusMeta = findingStatusMeta(finding.status);
  return (
    <>
      <div className="rounded-xl border border-border bg-[#080d14] p-4">
        <div className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
          <div>
            <div className="text-[10px] font-semibold uppercase tracking-[0.14em] text-slate-500">Triage status</div>
            <p className="mt-1 text-[11px] leading-relaxed text-slate-500">Update the finding status. The change is saved by the backend and reflected on the dashboard.</p>
          </div>
          <div className="flex shrink-0 items-center gap-2">
            {changingStatus && <Spinner className="text-cyan-300" />}
            <Select value={finding.status} onValueChange={onStatusChange} disabled={changingStatus}>
              <SelectTrigger className="w-[190px]" aria-label="Finding status">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {FINDING_STATUSES.map((option) => (
                  <SelectItem key={option.value} value={option.value}>
                    {option.label}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
        </div>
        <div className="mt-2.5 flex items-center gap-2">
          <span className={cn("inline-flex items-center gap-1.5 rounded-md border px-2 py-0.5 text-[11px] font-medium", statusMeta.tone)}>
            <span className="size-1.5 rounded-full bg-current" />
            Current: {statusMeta.label}
          </span>
          <span className="text-[10px] text-slate-600">Select a different value to save</span>
        </div>
        {statusError && (
          <div role="alert" className="mt-2.5 rounded-md border border-red-500/25 bg-red-500/[0.07] px-3 py-2 text-[11px] text-red-200">
            {statusError}
          </div>
        )}
      </div>

      <p className="mt-4 text-sm leading-relaxed text-slate-300">{finding.description || "No description provided."}</p>

      <div className="mt-4 grid grid-cols-2 gap-2.5 sm:grid-cols-4">
        <MetaTile label="Severity">
          <SeverityBadge severity={finding.severity} />
        </MetaTile>
        <MetaTile label="Confidence">
          <span className="capitalize">{finding.confidence || "—"}</span>
        </MetaTile>
        <MetaTile label="Category">
          <span className="font-mono text-[11px]">{finding.category || "—"}</span>
        </MetaTile>
        <MetaTile label="Source">
          <span className="font-mono text-[11px]">{finding.source || "—"}</span>
        </MetaTile>
        <MetaTile label="Component" className="col-span-2">
          <span className="break-all font-mono text-[11px]">{finding.component || "—"}</span>
        </MetaTile>
        <MetaTile label="Occurrences">
          <span className="font-mono text-[11px]">×{finding.occurrences ?? 1}</span>
        </MetaTile>
        <MetaTile label="Finding ID">
          <span className="break-all font-mono text-[10px]">{finding.id}</span>
        </MetaTile>
        <MetaTile label="First seen" className="col-span-1 sm:col-span-2">
          <span className="font-mono text-[11px]">{formatTimestamp(finding.first_seen)}</span>
        </MetaTile>
        <MetaTile label="Last seen" className="col-span-1 sm:col-span-2">
          <span className="font-mono text-[11px]">{formatTimestamp(finding.last_seen)}</span>
        </MetaTile>
        <MetaTile label="Fingerprint (dedupe key)" className="col-span-2 sm:col-span-4">
          <span className="break-all font-mono text-[10px] text-slate-400">{finding.fingerprint || "—"}</span>
        </MetaTile>
      </div>

      <div className="mt-4 grid gap-3 md:grid-cols-2">
        <div className="rounded-xl border border-cyan-500/20 bg-cyan-500/[0.035] p-4">
          <div className="text-[10px] font-semibold uppercase tracking-[0.14em] text-cyan-300/80">Expected behaviour</div>
          <p className="mt-1.5 text-xs leading-relaxed text-slate-300">{finding.expected_behavior || "—"}</p>
        </div>
        <div className="rounded-xl border border-amber-500/20 bg-amber-500/[0.035] p-4">
          <div className="text-[10px] font-semibold uppercase tracking-[0.14em] text-amber-300/80">Observed behaviour</div>
          <p className="mt-1.5 text-xs leading-relaxed text-slate-300">{finding.observed_behavior || "—"}</p>
        </div>
      </div>

      <div className="mt-4 rounded-xl border border-emerald-500/20 bg-emerald-500/[0.035] p-4">
        <div className="flex items-center gap-2 text-[10px] font-semibold uppercase tracking-[0.14em] text-emerald-300/80">
          <Wrench className="size-3.5" />
          Recommended remediation
        </div>
        <p className="mt-1.5 text-xs leading-relaxed text-slate-200">{finding.remediation || "No remediation guidance provided."}</p>
      </div>

      {finding.trace_id && (
        <div className="mt-4 rounded-xl border border-border bg-[#080d14] p-4">
          <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">Trace reference</div>
          <div className="mt-1.5 break-all font-mono text-xs text-slate-200">{finding.trace_id}</div>
          <div className="mt-2.5 flex flex-wrap gap-1.5">
            <Button variant="outline" size="sm" asChild>
              <Link href={`/provenance?trace_id=${encodeURIComponent(finding.trace_id)}`}>Open data flow</Link>
            </Button>
            <Button variant="outline" size="sm" asChild>
              <Link href={`/graph?trace=${encodeURIComponent(finding.trace_id)}`}>Open execution graph</Link>
            </Button>
          </div>
        </div>
      )}

      <div className="mt-4">
        <div className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-slate-400">Sanitized supporting evidence</div>
        <JsonViewer value={finding.evidence} maxHeight={360} emptyLabel="No supporting evidence stored." />
      </div>

      {finding.source === "lab" && (
        <div className="mt-4">
          <Button variant="secondary" size="sm" asChild>
            <Link href="/lab">
              <FlaskConical />
              Open validation lab
            </Link>
          </Button>
        </div>
      )}
    </>
  );
}

export default function FindingsPage() {
  const [agentParam, setAgentParam] = useUrlParam("agent");
  const [traceParam, setTraceParam] = useUrlParam("trace_id");
  const { data, error, loading, refreshing, reload, retry, setData } = useLoader(
    (signal) => api.findings({ agent: agentParam || undefined, trace_id: traceParam || undefined, limit: 200 }, signal),
    [agentParam, traceParam],
    { intervalMs: 30000 },
  );
  useLiveRefresh(reload, ["finding.created", "finding.updated", "lab.completed", "agent.updated"], 450);

  const items = useMemo(() => data?.items ?? [], [data]);
  const total = data?.total ?? items.length;

  const [search, setSearch] = useState("");
  const debouncedSearch = useDebouncedValue(search, 200);
  const [severityFilter, setSeverityFilter] = useState("all");
  const [statusFilter, setStatusFilter] = useState("all");
  const [categoryFilter, setCategoryFilter] = useState("all");
  const [sorting, setSorting] = useState<SortingState>([{ id: "severity", desc: true }]);
  const [pagination, setPagination] = useState<PaginationState>({ pageIndex: 0, pageSize: 12 });

  const [findingParam, setFindingParam] = useUrlParam("finding");
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [changingStatus, setChangingStatus] = useState(false);
  const [statusError, setStatusError] = useState<string | null>(null);

  const [exporting, setExporting] = useState<"json" | "html" | null>(null);
  const [exportError, setExportError] = useState<string | null>(null);

  useEffect(() => {
    setSelectedId(findingParam || null);
    setStatusError(null);
  }, [findingParam]);

  useEffect(() => {
    setPagination((prev) => ({ ...prev, pageIndex: 0 }));
  }, [debouncedSearch, severityFilter, statusFilter, categoryFilter]);

  const categories = useMemo(() => Array.from(new Set(items.map((finding) => finding.category).filter(Boolean))).sort((a, b) => a.localeCompare(b)), [items]);
  const q = debouncedSearch.trim().toLowerCase();

  const filtered = useMemo(() => {
    return items.filter((finding) => {
      if (severityFilter !== "all" && finding.severity !== severityFilter) return false;
      if (statusFilter !== "all" && finding.status !== statusFilter) return false;
      if (categoryFilter !== "all" && finding.category !== categoryFilter) return false;
      if (!q) return true;
      return [finding.id, finding.title, finding.category, finding.component, finding.description, finding.status, finding.severity].join(" ").toLowerCase().includes(q);
    });
  }, [items, severityFilter, statusFilter, categoryFilter, q]);

  const selectedFinding = useMemo(() => (selectedId ? items.find((finding) => finding.id === selectedId) ?? null : null), [items, selectedId]);

  const openFinding = (id: string) => {
    setSelectedId(id);
    setStatusError(null);
    setFindingParam(id);
  };

  const closeFinding = (open: boolean) => {
    if (open) return;
    setSelectedId(null);
    setStatusError(null);
    setFindingParam("");
  };

  const changeStatus = async (nextStatus: string) => {
    if (!selectedFinding || nextStatus === selectedFinding.status) return;
    setChangingStatus(true);
    setStatusError(null);
    try {
      const updated = await api.updateFindingStatus(selectedFinding.id, nextStatus);
      setData((prev) =>
        prev
          ? {
              ...prev,
              items: prev.items.map((finding) => (finding.id === updated.id ? updated : finding)),
            }
          : prev,
      );
      reload();
    } catch (err) {
      setStatusError(errorMessage(err));
    } finally {
      setChangingStatus(false);
    }
  };

  const filtersActive = Boolean(search || severityFilter !== "all" || statusFilter !== "all" || categoryFilter !== "all" || agentParam || traceParam);
  const clearFilters = () => {
    setSearch("");
    setSeverityFilter("all");
    setStatusFilter("all");
    setCategoryFilter("all");
    setAgentParam("");
    setTraceParam("");
  };

  const exportParams = {
    q: debouncedSearch.trim() || undefined,
    severity: severityFilter !== "all" ? severityFilter : undefined,
    status: statusFilter !== "all" ? statusFilter : undefined,
    category: categoryFilter !== "all" ? categoryFilter : undefined,
    agent: agentParam || undefined,
    trace_id: traceParam || undefined,
  };

  const runExport = async (format: "json" | "html") => {
    setExporting(format);
    setExportError(null);
    try {
      const stamp = new Date().toISOString().replace(/[:.]/g, "-");
      await downloadExport("/api/v1/findings/export", { format, ...exportParams }, `agentscope-findings-${stamp}.${format}`);
    } catch (err) {
      setExportError(errorMessage(err));
    } finally {
      setExporting(null);
    }
  };

  const columns = useMemo<ColumnDef<Finding>[]>(
    () => [
      {
        id: "id",
        accessorKey: "id",
        header: ({ column }) => <SortButton label="ID" column={column as Column<Finding, unknown>} />,
        cell: ({ row }) => (
          <span className="whitespace-nowrap font-mono text-[10px] text-slate-500" title={row.original.id}>
            {row.original.id}
          </span>
        ),
      },
      {
        id: "title",
        accessorKey: "title",
        header: ({ column }) => <SortButton label="Title" column={column as Column<Finding, unknown>} />,
        cell: ({ row }) => (
          <div className="max-w-[360px]">
            <div className="flex items-center gap-2">
              <span className="truncate text-xs font-medium text-slate-100" title={row.original.title}>
                {row.original.title}
              </span>
              {(row.original.occurrences ?? 1) > 1 && (
                <span className="shrink-0 rounded border border-border bg-secondary/60 px-1.5 py-0.5 font-mono text-[9px] text-slate-400">×{row.original.occurrences}</span>
              )}
            </div>
            <div className="mt-0.5 line-clamp-1 text-[11px] text-slate-500" title={row.original.description}>
              {row.original.description}
            </div>
          </div>
        ),
      },
      {
        id: "category",
        accessorKey: "category",
        header: ({ column }) => <SortButton label="Category" column={column as Column<Finding, unknown>} />,
        cell: ({ row }) => (
          <span className="inline-flex whitespace-nowrap rounded-md border border-border bg-[#0b121b] px-1.5 py-0.5 font-mono text-[10px] text-slate-300">{row.original.category || "—"}</span>
        ),
      },
      {
        id: "severity",
        accessorFn: (row) => severityRank(row.severity),
        header: ({ column }) => <SortButton label="Severity" column={column as Column<Finding, unknown>} />,
        cell: ({ row }) => <SeverityBadge severity={row.original.severity} />,
      },
      {
        id: "confidence",
        accessorFn: (row) => CONFIDENCE_ORDER[row.confidence ?? ""] ?? 0,
        header: ({ column }) => <SortButton label="Confidence" column={column as Column<Finding, unknown>} />,
        cell: ({ row }) => <span className="whitespace-nowrap text-xs capitalize text-slate-300">{row.original.confidence || "—"}</span>,
      },
      {
        id: "component",
        accessorKey: "component",
        header: "Component",
        enableSorting: false,
        cell: ({ row }) => (
          <span className="block max-w-[160px] truncate font-mono text-[11px] text-slate-400" title={row.original.component}>
            {row.original.component || "—"}
          </span>
        ),
      },
      {
        id: "status",
        accessorKey: "status",
        header: ({ column }) => <SortButton label="Status" column={column as Column<Finding, unknown>} />,
        cell: ({ row }) => <FindingStatusBadge status={row.original.status} />,
      },
      {
        id: "last_seen",
        accessorKey: "last_seen",
        header: ({ column }) => <SortButton label="Last seen" column={column as Column<Finding, unknown>} />,
        cell: ({ row }) => (
          <span className="whitespace-nowrap text-[11px] text-slate-400" title={formatTimestamp(row.original.last_seen)}>
            {formatRelative(row.original.last_seen)}
          </span>
        ),
      },
    ],
    [],
  );

  const table = useReactTable({
    data: filtered,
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

  const pageRows = table.getRowModel().rows;
  const rangeStart = filtered.length === 0 ? 0 : pagination.pageIndex * pagination.pageSize + 1;
  const rangeEnd = Math.min(filtered.length, (pagination.pageIndex + 1) * pagination.pageSize);

  return (
    <div>
      <PageHeader
        kicker="Remediation queue"
        icon={Bug}
        title="Findings"
        description="Deduplicated issues raised by validation scenarios and policy events. Every finding links expected behavior, observed behavior, sanitized evidence and a status."
        actions={
          <>
            <Button variant="outline" size="sm" onClick={reload} disabled={refreshing || loading}>
              <RefreshCw className={refreshing ? "animate-spin" : ""} />
              Refresh
            </Button>
            <Button variant="secondary" size="sm" onClick={() => void runExport("json")} disabled={exporting !== null}>
              {exporting === "json" ? <Spinner /> : <FileJson />}
              Export JSON
            </Button>
            <Button size="sm" onClick={() => void runExport("html")} disabled={exporting !== null}>
              {exporting === "html" ? <Spinner /> : <FileText />}
              Export HTML
            </Button>
          </>
        }
      />

      {exportError && <ErrorBanner message={exportError} title="Export failed" className="mb-4" />}
      {error && <ErrorBanner message={error} title={data ? "Findings refresh failed" : "Could not load findings"} onRetry={retry} className="mb-4" />}
      {traceParam && (
        <Notice
          tone="info"
          title="Filtered to one trace"
          className="mb-4"
          action={
            <div className="flex flex-wrap gap-1.5">
              <Button variant="outline" size="sm" asChild>
                <Link href={`/provenance?trace_id=${encodeURIComponent(traceParam)}`}>Open data flow</Link>
              </Button>
              <Button variant="outline" size="sm" onClick={() => setTraceParam("")}>Clear trace filter</Button>
            </div>
          }
        >
          Showing findings linked to trace <span className="font-mono">{traceParam}</span>.
        </Notice>
      )}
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
          Showing findings associated with agent <span className="font-mono">{agentParam}</span>.
        </Notice>
      )}

      <Card className="mb-4">
        <CardContent className="p-4">
          <div className="flex flex-col gap-3 xl:flex-row xl:items-center">
            <div className="relative min-w-0 flex-1">
              <Search className="pointer-events-none absolute left-3 top-1/2 size-4 -translate-y-1/2 text-slate-500" />
              <Input
                value={search}
                onChange={(event) => setSearch(event.target.value)}
                placeholder="Search title, category, component, description, id…"
                className="pl-9 pr-9"
                aria-label="Search findings"
              />
              {search && (
                <button
                  type="button"
                  onClick={() => setSearch("")}
                  className="absolute right-2.5 top-1/2 -translate-y-1/2 cursor-pointer rounded p-1 text-slate-500 hover:text-slate-200"
                  aria-label="Clear search"
                >
                  <X className="size-3.5" />
                </button>
              )}
            </div>
            <div className="grid grid-cols-1 gap-2 min-[420px]:grid-cols-3 xl:flex xl:items-center">
              <Select value={severityFilter} onValueChange={setSeverityFilter}>
                <SelectTrigger className="w-full xl:w-[165px]" aria-label="Filter by severity">
                  <SelectValue placeholder="All severities" />
                </SelectTrigger>
                <SelectContent>
                  {SEVERITY_OPTIONS.map((option) => (
                    <SelectItem key={option.value} value={option.value}>
                      {option.label}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              <Select value={statusFilter} onValueChange={setStatusFilter}>
                <SelectTrigger className="w-full xl:w-[165px]" aria-label="Filter by status">
                  <SelectValue placeholder="All statuses" />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">All statuses</SelectItem>
                  {FINDING_STATUSES.map((option) => (
                    <SelectItem key={option.value} value={option.value}>
                      {option.label}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              <Select value={categoryFilter} onValueChange={setCategoryFilter}>
                <SelectTrigger className="w-full xl:w-[175px]" aria-label="Filter by category">
                  <SelectValue placeholder="All categories" />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">All categories</SelectItem>
                  {categories.map((category) => (
                    <SelectItem key={category} value={category} className="font-mono text-xs">
                      {category}
                    </SelectItem>
                  ))}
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
              Showing <span className="font-mono text-slate-300">{filtered.length}</span> of <span className="font-mono text-slate-300">{total}</span> findings
            </span>
            {filtersActive && <span className="text-cyan-300/80">Filters applied · exports use the same filters</span>}
            <span className="ml-auto hidden items-center gap-1.5 sm:inline-flex">
              <Download className="size-3 text-slate-600" />
              JSON and self-contained HTML reports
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
                icon={Bug}
                title={items.length === 0 ? "No findings yet" : "No findings match these filters"}
                description={
                  items.length === 0
                    ? "Run the validation lab to exercise the ten deterministic security checks. Findings are deduplicated by fingerprint so repeated runs update the existing item."
                    : "Try a different search, or clear the severity, status and category filters."
                }
                action={
                  items.length === 0 ? (
                    <Button size="sm" asChild>
                      <Link href="/lab">
                        <FlaskConical />
                        Open validation lab
                      </Link>
                    </Button>
                  ) : (
                    <Button variant="secondary" size="sm" onClick={clearFilters}>
                      <FilterX />
                      Clear filters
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
                      onClick={() => openFinding(row.original.id)}
                      onKeyDown={(event) => {
                        if (event.key === "Enter" || event.key === " ") {
                          event.preventDefault();
                          openFinding(row.original.id);
                        }
                      }}
                      className="cursor-pointer outline-none focus-visible:bg-cyan-500/[0.06]"
                      aria-label={`Open finding ${row.original.title}`}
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
                  <span className="font-mono text-slate-300">{filtered.length}</span>
                  {total !== items.length ? <span className="text-slate-600"> (loaded {items.length} of {total})</span> : null}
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
        <Notice tone="info" title="Findings response was empty">
          Check the AgentScope server logs for details.
        </Notice>
      ) : null}

      <Sheet open={Boolean(selectedId)} onOpenChange={closeFinding}>
        <SheetContent className="sm:max-w-[700px] lg:max-w-[780px]">
          {selectedFinding ? (
            <>
              <SheetHeader>
                <div className="flex flex-wrap items-center gap-1.5">
                  <SeverityBadge severity={selectedFinding.severity} />
                  <FindingStatusBadge status={selectedFinding.status} />
                  <span className="inline-flex items-center rounded-md border border-border bg-[#0b121b] px-2 py-0.5 text-[11px] text-slate-300">
                    confidence: <span className="ml-1 capitalize">{selectedFinding.confidence || "—"}</span>
                  </span>
                </div>
                <SheetTitle className="mt-2.5 text-[16px] leading-snug">{selectedFinding.title}</SheetTitle>
                <SheetDescription>
                  <span className="font-mono">{selectedFinding.id}</span> · {selectedFinding.category} · {selectedFinding.component}
                </SheetDescription>
              </SheetHeader>
              <SheetBody>
                <FindingDetail finding={selectedFinding} changingStatus={changingStatus} statusError={statusError} onStatusChange={(status) => void changeStatus(status)} />
              </SheetBody>
            </>
          ) : loading && !data ? (
            <>
              <SheetHeader>
                <SheetTitle>Loading finding…</SheetTitle>
                <SheetDescription>Fetching finding details.</SheetDescription>
              </SheetHeader>
              <SheetBody>
                <div className="space-y-3">
                  <Skeleton className="h-24 w-full" />
                  <Skeleton className="h-40 w-full" />
                </div>
              </SheetBody>
            </>
          ) : (
            <>
              <SheetHeader>
                <SheetTitle>Finding not found</SheetTitle>
                <SheetDescription>The selected finding is not in the current result set.</SheetDescription>
              </SheetHeader>
              <SheetBody>
                <EmptyState icon={Bug} title="Finding unavailable" description="It may have been removed, or the link is out of date." />
              </SheetBody>
            </>
          )}
        </SheetContent>
      </Sheet>
    </div>
  );
}
