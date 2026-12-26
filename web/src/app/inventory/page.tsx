"use client";

import { useMemo, useState } from "react";
import {
  Activity,
  Boxes,
  Check,
  CircleX,
  Database,
  Eye,
  FileText,
  FilterX,
  MessageSquareText,
  RefreshCw,
  Search,
  Server,
  ShieldCheck,
  ShieldAlert,
  Sparkles,
  Wrench,
  X,
} from "lucide-react";
import { AuthBadge, HealthBadge, RiskBadge } from "@/components/badges";
import { JsonViewer } from "@/components/json-viewer";
import { PageHeader } from "@/components/page-header";
import { CardSkeletons, EmptyState, ErrorBanner, TableSkeleton } from "@/components/states";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Sheet, SheetBody, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { api } from "@/lib/api";
import { formatNumber, formatRelative, formatTimestamp } from "@/lib/format";
import { useLoader } from "@/lib/hooks";
import type { InventoryResponse, PromptArgument, ResourceItem, PromptItem, Tool } from "@/lib/types";
import { cn } from "@/lib/utils";
import { useLiveRefresh } from "@/lib/ws";

function parsePromptArguments(value: unknown): PromptArgument[] {
  if (Array.isArray(value)) {
    return value.filter((item): item is PromptArgument => Boolean(item && typeof item === "object" && typeof (item as PromptArgument).name === "string"));
  }
  if (value && typeof value === "object") {
    return Object.entries(value as Record<string, unknown>).map(([name, raw]) => {
      if (raw && typeof raw === "object") {
        const obj = raw as Record<string, unknown>;
        return { name, description: typeof obj.description === "string" ? obj.description : undefined, required: Boolean(obj.required) };
      }
      return { name, required: Boolean(raw) };
    });
  }
  return [];
}

function MetaTile({ label, children, className }: { label: string; children: React.ReactNode; className?: string }) {
  return (
    <div className={cn("min-w-0 rounded-lg border border-border/70 bg-[#080d14] px-3 py-2.5", className)}>
      <div className="text-[10px] font-medium uppercase tracking-[0.12em] text-slate-500">{label}</div>
      <div className="mt-1 break-words text-xs text-slate-200">{children}</div>
    </div>
  );
}

function BooleanCell({ value, trueLabel = "Yes", falseLabel = "No" }: { value: boolean; trueLabel?: string; falseLabel?: string }) {
  return (
    <span className={cn("inline-flex items-center gap-1.5 text-xs", value ? "text-emerald-300" : "text-slate-500")}>
      {value ? <Check className="size-3.5" /> : <X className="size-3.5" />}
      {value ? trueLabel : falseLabel}
    </span>
  );
}

function ToolDetailSheet({ tool }: { tool: Tool }) {
  const auth = tool.authorization;
  const roles = auth?.roles ?? [];
  const permissions = tool.declared_permissions ?? [];
  return (
    <>
      <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-4">
        <MetaTile label="Server">
          <span className="block truncate" title={tool.server_name || tool.server_id}>
            {tool.server_name || tool.server_id}
          </span>
        </MetaTile>
        <MetaTile label="Transport">
          <span className="font-mono text-[11px]">{tool.transport || "—"}</span>
        </MetaTile>
        <MetaTile label="Owner risk">
          <RiskBadge risk={tool.owner_risk} />
        </MetaTile>
        <MetaTile label="Read-only">
          <BooleanCell value={tool.read_only} />
        </MetaTile>
        <MetaTile label="Destination" className="col-span-2">
          <span className="font-mono text-[11px]">{tool.destination || "—"}</span>
        </MetaTile>
        <MetaTile label="Memory integration">
          <span className="font-mono text-[11px]">{tool.memory_integration || "—"}</span>
        </MetaTile>
        <MetaTile label="Advertised">
          <div className="flex flex-wrap items-center gap-1.5">
            <span className={cn("text-xs font-medium", tool.advertised ? "text-emerald-300" : "text-slate-400")}>{tool.advertised ? "Yes" : "Not seen"}</span>
            {tool.advertised_source && <span className="font-mono text-[10px] text-slate-500">{tool.advertised_source}</span>}
          </div>
        </MetaTile>
      </div>

      <div className="mt-4 rounded-xl border border-cyan-500/20 bg-cyan-500/[0.04] p-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2 text-xs font-semibold text-cyan-100">
            <ShieldCheck className="size-4 text-cyan-300" />
            Verified authorization
          </div>
          <AuthBadge state={auth?.state} />
        </div>
        <p className="mt-2 text-xs leading-relaxed text-slate-300">{auth?.note || "Authorization is derived from the active policy only."}</p>
        <div className="mt-3 flex flex-wrap items-center gap-1.5">
          <span className="text-[10px] font-medium uppercase tracking-wider text-slate-500">Allowed roles</span>
          {roles.length > 0 ? (
            roles.map((role) => (
              <span key={role} className="rounded-md border border-cyan-500/20 bg-cyan-500/10 px-2 py-0.5 font-mono text-[10px] text-cyan-200">
                {role}
              </span>
            ))
          ) : (
            <span className="text-[11px] text-slate-500">None</span>
          )}
        </div>
        <p className="mt-3 text-[10px] leading-relaxed text-slate-500">
          Computed from policy tool allow/deny rules and role rules at request time. Advertised names, descriptions, annotations and observed traffic never grant
          permission.
        </p>
      </div>

      <div className="mt-4 rounded-xl border border-border bg-[#080d14] p-4">
        <div className="flex items-center gap-2 text-xs font-semibold text-slate-200">
          <Activity className="size-3.5 text-emerald-300" />
          Observed behaviour
        </div>
        <div className="mt-3 grid grid-cols-3 gap-2.5">
          <div className="rounded-lg border border-border/70 bg-[#060a10] px-3 py-2.5">
            <div className="text-[9px] font-medium uppercase tracking-wider text-slate-500">Executed calls</div>
            <div className="mt-1 font-mono text-lg font-semibold text-emerald-300">{formatNumber(tool.observed_calls)}</div>
          </div>
          <div className="rounded-lg border border-border/70 bg-[#060a10] px-3 py-2.5">
            <div className="text-[9px] font-medium uppercase tracking-wider text-slate-500">Denied attempts</div>
            <div className="mt-1 font-mono text-lg font-semibold text-red-300">{formatNumber(tool.observed_denied_calls)}</div>
          </div>
          <div className="rounded-lg border border-border/70 bg-[#060a10] px-3 py-2.5">
            <div className="text-[9px] font-medium uppercase tracking-wider text-slate-500">Last invoked</div>
            <div className="mt-1.5 text-xs text-slate-300" title={formatTimestamp(tool.last_invoked_at)}>
              {tool.last_invoked_at ? formatRelative(tool.last_invoked_at) : "Never"}
            </div>
          </div>
        </div>
      </div>

      <div className="mt-4">
        <div className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-slate-400">Declared permissions</div>
        {permissions.length > 0 ? (
          <div className="flex flex-wrap gap-1.5">
            {permissions.map((perm) => (
              <span key={perm} className="rounded-md border border-border bg-[#0b121b] px-2 py-1 font-mono text-[11px] text-slate-200">
                {perm}
              </span>
            ))}
          </div>
        ) : (
          <div className="rounded-lg border border-dashed border-border px-4 py-4 text-xs text-slate-500">No owner-declared permissions.</div>
        )}
        <p className="mt-1.5 text-[10px] text-slate-500">Configured by the owner. These labels are metadata, not enforced permissions.</p>
      </div>

      <div className="mt-4">
        <div className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-slate-400">Input schema</div>
        <JsonViewer value={tool.input_schema} maxHeight={360} emptyLabel="No input schema advertised or configured." />
      </div>

      {tool.output_schema ? (
        <div className="mt-4">
          <div className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-slate-400">Output schema</div>
          <JsonViewer value={tool.output_schema} maxHeight={260} />
        </div>
      ) : null}

      <div className="mt-4 grid grid-cols-1 gap-2 text-[10px] text-slate-500 sm:grid-cols-2">
        <div>Advertised at: {tool.advertised_at ? formatTimestamp(tool.advertised_at) : "—"}</div>
        <div>Last updated: {tool.updated_at ? formatTimestamp(tool.updated_at) : "—"}</div>
      </div>
    </>
  );
}

function ServersGrid({ data }: { data: InventoryResponse }) {
  if (data.servers.length === 0) {
    return (
      <EmptyState
        icon={Server}
        title="No MCP servers configured"
        description="Add developer-owned stdio or Streamable HTTP MCP servers in config/agentscope.yaml, then restart AgentScope."
      />
    );
  }
  return (
    <div className="grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-3">
      {data.servers.map((server) => {
        const status = server.health?.status;
        return (
          <Card key={server.id} className="group relative overflow-hidden transition-colors hover:border-[#2b3b50]">
            <CardContent className="p-4">
              <div className="flex items-start justify-between gap-3">
                <div className="flex min-w-0 items-start gap-3">
                  <span className="flex size-9 shrink-0 items-center justify-center rounded-lg border border-border bg-[#0d151f] text-cyan-300">
                    <Server className="size-4" />
                  </span>
                  <div className="min-w-0">
                    <div className="truncate text-sm font-semibold text-white" title={server.name}>
                      {server.name}
                    </div>
                    <div className="mt-0.5 flex flex-wrap items-center gap-1.5 text-[10px] text-slate-500">
                      <span className="truncate font-mono">{server.id}</span>
                      <span>·</span>
                      <span className="rounded border border-border bg-secondary/60 px-1.5 py-0.5 font-mono text-[9px] text-slate-400">{server.transport}</span>
                    </div>
                  </div>
                </div>
                <HealthBadge status={status} />
              </div>
              <p className="mt-3 line-clamp-2 min-h-[32px] text-[11px] leading-relaxed text-slate-500">{server.description || "No description configured."}</p>
              {server.url && <div className="mt-2 truncate font-mono text-[10px] text-slate-600">{server.url}</div>}
              {server.health?.last_error && (
                <div className="mt-2 line-clamp-1 rounded border border-red-500/20 bg-red-500/[0.06] px-2 py-1 font-mono text-[10px] text-red-300" title={server.health.last_error}>
                  {server.health.last_error}
                </div>
              )}
              <div className="mt-3 flex flex-wrap items-center gap-2 border-t border-border/70 pt-3">
                <span className="inline-flex items-center gap-1 text-[10px] text-slate-400">
                  <Wrench className="size-3 text-cyan-400/80" />
                  {server.tool_count} tools
                </span>
                <span className="text-slate-700">·</span>
                <span className="text-[10px] text-slate-400">{server.resource_count} resources</span>
                <span className="text-slate-700">·</span>
                <span className="text-[10px] text-slate-400">{server.prompt_count} prompts</span>
                {server.memory_integrations?.length > 0 && (
                  <span className="ml-auto inline-flex items-center gap-1 rounded-md border border-emerald-500/20 bg-emerald-500/[0.07] px-1.5 py-0.5 text-[9px] font-medium text-emerald-300">
                    <Database className="size-2.5" />
                    {server.memory_integrations.join(", ")}
                  </span>
                )}
              </div>
            </CardContent>
          </Card>
        );
      })}
    </div>
  );
}

export default function InventoryPage() {
  const { data, error, loading, refreshing, reload, retry } = useLoader((signal) => api.inventory(signal), [], { intervalMs: 30000 });
  useLiveRefresh(reload, ["inventory.updated", "traffic.updated", "server.health", "policy.updated", "event.created"], 600);

  const [tab, setTab] = useState("tools");
  const [search, setSearch] = useState("");
  const [riskFilter, setRiskFilter] = useState("all");
  const [authFilter, setAuthFilter] = useState("all");
  const [selectedToolKey, setSelectedToolKey] = useState<string | null>(null);

  const tools = data?.tools ?? [];
  const resources = data?.resources ?? [];
  const prompts = data?.prompts ?? [];
  const memories = data?.memory_integrations ?? [];

  const selectedTool = useMemo(() => {
    if (!selectedToolKey) return null;
    return tools.find((tool) => `${tool.server_id}::${tool.name}` === selectedToolKey) ?? null;
  }, [tools, selectedToolKey]);

  const q = search.trim().toLowerCase();
  const filteredTools = useMemo(() => {
    return tools.filter((tool) => {
      if (riskFilter !== "all" && tool.owner_risk !== riskFilter) return false;
      if (authFilter !== "all" && (tool.authorization?.state ?? "unverified") !== authFilter) return false;
      if (!q) return true;
      return [tool.name, tool.description, tool.server_name ?? "", tool.server_id, tool.destination, tool.memory_integration ?? "", ...(tool.declared_permissions ?? [])]
        .join(" ")
        .toLowerCase()
        .includes(q);
    });
  }, [tools, riskFilter, authFilter, q]);

  const filteredResources = useMemo(
    () =>
      resources.filter((res) => {
        if (!q) return true;
        return [res.name, res.uri, res.description, res.mime_type, res.server_name ?? "", res.server_id].join(" ").toLowerCase().includes(q);
      }),
    [resources, q],
  );

  const filteredPrompts = useMemo(
    () =>
      prompts.filter((prompt) => {
        if (!q) return true;
        return [prompt.name, prompt.description, prompt.server_name ?? "", prompt.server_id].join(" ").toLowerCase().includes(q);
      }),
    [prompts, q],
  );

  const filteredMemories = useMemo(
    () =>
      memories.filter((mem) => {
        if (!q) return true;
        return [mem.name, mem.server_name ?? "", mem.server_id].join(" ").toLowerCase().includes(q);
      }),
    [memories, q],
  );

  const toolsFilterActive = Boolean(search || riskFilter !== "all" || authFilter !== "all");
  const clearToolFilters = () => {
    setSearch("");
    setRiskFilter("all");
    setAuthFilter("all");
  };

  const healthyServers = (data?.servers ?? []).filter((server) => server.health?.status === "healthy").length;
  const verifiedTools = tools.filter((tool) => tool.authorization?.state === "verified").length;

  return (
    <div>
      <PageHeader
        kicker="Capability catalog"
        icon={Boxes}
        title="Tool inventory"
        description="Configured servers, advertised capabilities and observed tool use. Every tool keeps advertised, observed and verified-authorization states separate."
        actions={
          <Button variant="outline" size="sm" onClick={reload} disabled={refreshing || loading}>
            <RefreshCw className={refreshing ? "animate-spin" : ""} />
            Refresh
          </Button>
        }
      />

      {error && <ErrorBanner message={error} title={data ? "Inventory refresh failed" : "Could not load the inventory"} onRetry={retry} className="mb-4" />}

      {loading && !data ? (
        <div className="space-y-5">
          <CardSkeletons count={4} />
          <TableSkeleton rows={7} />
        </div>
      ) : data ? (
        <div className="space-y-5">
          <div className="flex flex-wrap items-center gap-x-5 gap-y-1 rounded-lg border border-border bg-[#080d14]/70 px-4 py-2.5 text-[11px] text-slate-500">
            <span>
              <span className="font-mono font-semibold text-slate-200">{data.servers.length}</span> MCP servers configured ·{" "}
              <span className="text-emerald-300">{healthyServers} healthy</span>
            </span>
            <span>
              <span className="font-mono font-semibold text-slate-200">{tools.length}</span> tools ·{" "}
              <span className="text-cyan-300">{verifiedTools} verified by policy</span>
            </span>
            <span className="ml-auto hidden sm:inline">Generated {formatTimestamp(data.generated_at)}</span>
          </div>

          <section aria-label="MCP servers">
            <div className="mb-3 flex items-center gap-2">
              <h2 className="text-xs font-semibold uppercase tracking-[0.14em] text-slate-400">Connected MCP servers</h2>
              <span className="h-px flex-1 bg-border" />
            </div>
            <ServersGrid data={data} />
          </section>

          <div className="rounded-xl border border-amber-500/20 bg-amber-500/[0.035] p-4">
            <div className="flex items-start gap-3">
              <span className="mt-0.5 flex size-8 shrink-0 items-center justify-center rounded-lg border border-amber-400/25 bg-amber-500/10 text-amber-300">
                <ShieldAlert className="size-4" />
              </span>
              <div>
                <div className="text-[13px] font-semibold text-amber-100">Advertised, observed and verified are three different facts</div>
                <p className="mt-0.5 text-xs leading-relaxed text-amber-100/60">
                  A server can advertise a capability that no policy allows. An observed call does not prove authorization. Effective permission comes only from the
                  active policy.
                </p>
              </div>
            </div>
            <div className="mt-3 grid grid-cols-1 gap-2 sm:grid-cols-3">
              <div className="flex items-start gap-2.5 rounded-lg border border-border/70 bg-[#080d14] px-3 py-2.5">
                <Eye className="mt-0.5 size-3.5 shrink-0 text-cyan-300" />
                <div>
                  <div className="text-[11px] font-semibold text-slate-200">Advertised</div>
                  <div className="mt-0.5 text-[10px] leading-relaxed text-slate-500">Returned by tools/list, resources/list or prompts/list, or declared in owner config.</div>
                </div>
              </div>
              <div className="flex items-start gap-2.5 rounded-lg border border-border/70 bg-[#080d14] px-3 py-2.5">
                <Activity className="mt-0.5 size-3.5 shrink-0 text-emerald-300" />
                <div>
                  <div className="text-[11px] font-semibold text-slate-200">Observed</div>
                  <div className="mt-0.5 text-[10px] leading-relaxed text-slate-500">Counted from real proxied traffic: executed calls, denied attempts and last invocation.</div>
                </div>
              </div>
              <div className="flex items-start gap-2.5 rounded-lg border border-border/70 bg-[#080d14] px-3 py-2.5">
                <ShieldCheck className="mt-0.5 size-3.5 shrink-0 text-cyan-300" />
                <div>
                  <div className="text-[11px] font-semibold text-slate-200">Verified authorization</div>
                  <div className="mt-0.5 text-[10px] leading-relaxed text-slate-500">Explicitly allowed for at least one role by the active policy. Never inferred from tool names.</div>
                </div>
              </div>
            </div>
          </div>

          <Tabs value={tab} onValueChange={setTab}>
            <div className="flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
              <TabsList>
                <TabsTrigger value="tools">
                  <Wrench />
                  Tools
                  <span className="rounded bg-black/25 px-1.5 font-mono text-[10px]">{tools.length}</span>
                </TabsTrigger>
                <TabsTrigger value="resources">
                  <FileText />
                  Resources
                  <span className="rounded bg-black/25 px-1.5 font-mono text-[10px]">{resources.length}</span>
                </TabsTrigger>
                <TabsTrigger value="prompts">
                  <MessageSquareText />
                  Prompts
                  <span className="rounded bg-black/25 px-1.5 font-mono text-[10px]">{prompts.length}</span>
                </TabsTrigger>
                <TabsTrigger value="memory">
                  <Database />
                  Memory
                  <span className="rounded bg-black/25 px-1.5 font-mono text-[10px]">{memories.length}</span>
                </TabsTrigger>
              </TabsList>
              <div className="relative w-full lg:w-[320px]">
                <Search className="pointer-events-none absolute left-3 top-1/2 size-4 -translate-y-1/2 text-slate-500" />
                <Input value={search} onChange={(event) => setSearch(event.target.value)} placeholder="Search inventory…" className="pl-9 pr-9" aria-label="Search inventory" />
                {search && (
                  <button
                    type="button"
                    onClick={() => setSearch("")}
                    className="absolute right-2.5 top-1/2 -translate-y-1/2 cursor-pointer rounded p-1 text-slate-500 hover:text-slate-200"
                    aria-label="Clear inventory search"
                  >
                    <X className="size-3.5" />
                  </button>
                )}
              </div>
            </div>

            <TabsContent value="tools">
              <div className="mb-3 flex flex-col gap-2 sm:flex-row sm:items-center">
                <Select value={riskFilter} onValueChange={setRiskFilter}>
                  <SelectTrigger className="w-full sm:w-[150px]" aria-label="Filter tools by owner risk">
                    <SelectValue placeholder="All risk" />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="all">All owner risk</SelectItem>
                    <SelectItem value="critical">Critical</SelectItem>
                    <SelectItem value="high">High</SelectItem>
                    <SelectItem value="medium">Medium</SelectItem>
                    <SelectItem value="low">Low</SelectItem>
                  </SelectContent>
                </Select>
                <Select value={authFilter} onValueChange={setAuthFilter}>
                  <SelectTrigger className="w-full sm:w-[170px]" aria-label="Filter tools by authorization">
                    <SelectValue placeholder="All authorization" />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="all">All authorization</SelectItem>
                    <SelectItem value="verified">Verified</SelectItem>
                    <SelectItem value="denied">Not granted</SelectItem>
                    <SelectItem value="unverified">Unverified</SelectItem>
                  </SelectContent>
                </Select>
                <span className="text-[11px] text-slate-500">
                  Showing <span className="font-mono text-slate-300">{filteredTools.length}</span> of <span className="font-mono text-slate-300">{tools.length}</span> tools
                </span>
                {toolsFilterActive && (
                  <Button variant="ghost" size="sm" className="sm:ml-auto" onClick={clearToolFilters}>
                    <FilterX />
                    Clear filters
                  </Button>
                )}
              </div>
              <Card className="overflow-hidden">
                {filteredTools.length === 0 ? (
                  <CardContent className="p-5">
                    <EmptyState
                      icon={Wrench}
                      title={tools.length === 0 ? "No tools registered yet" : "No tools match these filters"}
                      description={
                        tools.length === 0
                          ? "Tools appear after a server advertises them in tools/list or through owner configuration (configured HTTP tools)."
                          : "Change the search text or clear the owner-risk and authorization filters."
                      }
                      action={
                        tools.length > 0 ? (
                          <Button variant="secondary" size="sm" onClick={clearToolFilters}>
                            <FilterX />
                            Clear filters
                          </Button>
                        ) : undefined
                      }
                    />
                  </CardContent>
                ) : (
                  <Table className="min-w-[1040px]">
                    <TableHeader>
                      <TableRow className="hover:bg-transparent">
                        <TableHead>Tool</TableHead>
                        <TableHead>Server</TableHead>
                        <TableHead>Risk</TableHead>
                        <TableHead>Read-only</TableHead>
                        <TableHead>Advertised</TableHead>
                        <TableHead>Observed usage</TableHead>
                        <TableHead>Authorization</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {filteredTools.map((tool) => (
                        <TableRow
                          key={`${tool.server_id}::${tool.name}`}
                          tabIndex={0}
                          onClick={() => setSelectedToolKey(`${tool.server_id}::${tool.name}`)}
                          onKeyDown={(event) => {
                            if (event.key === "Enter" || event.key === " ") {
                              event.preventDefault();
                              setSelectedToolKey(`${tool.server_id}::${tool.name}`);
                            }
                          }}
                          className="cursor-pointer outline-none focus-visible:bg-cyan-500/[0.06]"
                        >
                          <TableCell className="py-3">
                            <div className="max-w-[320px]">
                              <div className="truncate font-mono text-xs font-medium text-cyan-200" title={tool.name}>
                                {tool.name}
                              </div>
                              <div className="mt-0.5 line-clamp-1 text-[11px] text-slate-500" title={tool.description}>
                                {tool.description || "No description"}
                              </div>
                            </div>
                          </TableCell>
                          <TableCell className="py-3">
                            <div className="max-w-[130px] truncate text-xs text-slate-300" title={tool.server_name || tool.server_id}>
                              {tool.server_name || tool.server_id}
                            </div>
                            <div className="mt-0.5 font-mono text-[10px] text-slate-500">{tool.transport || "—"}</div>
                          </TableCell>
                          <TableCell className="py-3">
                            <RiskBadge risk={tool.owner_risk} />
                          </TableCell>
                          <TableCell className="py-3">
                            <BooleanCell value={tool.read_only} />
                          </TableCell>
                          <TableCell className="py-3">
                            <div className="flex flex-col items-start gap-1">
                              <span
                                className={cn(
                                  "inline-flex items-center gap-1 rounded-md border px-2 py-0.5 text-[11px] font-medium",
                                  tool.advertised ? "border-cyan-500/25 bg-cyan-500/10 text-cyan-200" : "border-slate-700/60 bg-slate-800/40 text-slate-400",
                                )}
                              >
                                {tool.advertised ? <Sparkles className="size-3" /> : <CircleX className="size-3" />}
                                {tool.advertised ? "Advertised" : "Not seen"}
                              </span>
                              {tool.advertised_source && <span className="font-mono text-[9px] text-slate-500">{tool.advertised_source}</span>}
                            </div>
                          </TableCell>
                          <TableCell className="py-3">
                            <div className="whitespace-nowrap text-xs text-slate-300">
                              <span className="font-mono">{tool.observed_calls}</span> calls
                              {tool.observed_denied_calls > 0 && (
                                <span className="ml-1.5 text-[10px] text-red-300/90">· {tool.observed_denied_calls} denied</span>
                              )}
                            </div>
                            <div className="mt-0.5 text-[10px] text-slate-500" title={formatTimestamp(tool.last_invoked_at)}>
                              {tool.last_invoked_at ? formatRelative(tool.last_invoked_at) : "Never invoked"}
                            </div>
                          </TableCell>
                          <TableCell className="py-3">
                            <div className="flex flex-col items-start gap-1">
                              <AuthBadge state={tool.authorization?.state} />
                              <span className="max-w-[160px] truncate text-[10px] text-slate-500" title={(tool.authorization?.roles ?? []).join(", ")}>
                                {(tool.authorization?.roles ?? []).length > 0 ? (tool.authorization?.roles ?? []).join(", ") : "No role allowed"}
                              </span>
                            </div>
                          </TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                )}
              </Card>
            </TabsContent>

            <TabsContent value="resources">
              <Card className="overflow-hidden">
                {filteredResources.length === 0 ? (
                  <CardContent className="p-5">
                    <EmptyState
                      icon={FileText}
                      title={resources.length === 0 ? "No resources advertised" : "No resources match your search"}
                      description="Resources appear when a configured server returns them from resources/list."
                    />
                  </CardContent>
                ) : (
                  <Table className="min-w-[820px]">
                    <TableHeader>
                      <TableRow className="hover:bg-transparent">
                        <TableHead>Resource</TableHead>
                        <TableHead>Server</TableHead>
                        <TableHead>MIME type</TableHead>
                        <TableHead>Advertised</TableHead>
                        <TableHead>Observed reads</TableHead>
                        <TableHead>Last read</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {filteredResources.map((res: ResourceItem) => (
                        <TableRow key={`${res.server_id}::${res.uri}`}>
                          <TableCell className="py-3">
                            <div className="max-w-[320px]">
                              <div className="truncate text-xs font-medium text-slate-200">{res.name || res.uri}</div>
                              <div className="mt-0.5 truncate font-mono text-[10px] text-cyan-200/80" title={res.uri}>
                                {res.uri}
                              </div>
                              {res.description && <div className="mt-1 line-clamp-1 text-[11px] text-slate-500">{res.description}</div>}
                            </div>
                          </TableCell>
                          <TableCell className="py-3 text-xs text-slate-300">{res.server_name || res.server_id}</TableCell>
                          <TableCell className="py-3 font-mono text-[10px] text-slate-400">{res.mime_type || "—"}</TableCell>
                          <TableCell className="py-3">
                            <span className={cn("text-xs", res.advertised ? "text-cyan-200" : "text-slate-500")}>{res.advertised ? "Advertised" : "Not seen"}</span>
                          </TableCell>
                          <TableCell className="py-3 font-mono text-xs text-slate-300">{res.observed_reads}</TableCell>
                          <TableCell className="py-3 text-[11px] text-slate-500" title={formatTimestamp(res.last_read_at)}>
                            {res.last_read_at ? formatRelative(res.last_read_at) : "Never"}
                          </TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                )}
              </Card>
            </TabsContent>

            <TabsContent value="prompts">
              <Card className="overflow-hidden">
                {filteredPrompts.length === 0 ? (
                  <CardContent className="p-5">
                    <EmptyState
                      icon={MessageSquareText}
                      title={prompts.length === 0 ? "No prompts advertised" : "No prompts match your search"}
                      description="Prompts appear when a configured server returns them from prompts/list."
                    />
                  </CardContent>
                ) : (
                  <Table className="min-w-[820px]">
                    <TableHeader>
                      <TableRow className="hover:bg-transparent">
                        <TableHead>Prompt</TableHead>
                        <TableHead>Server</TableHead>
                        <TableHead>Arguments</TableHead>
                        <TableHead>Advertised</TableHead>
                        <TableHead>Observed gets</TableHead>
                        <TableHead>Last get</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {filteredPrompts.map((prompt: PromptItem) => {
                        const args = parsePromptArguments(prompt.arguments);
                        return (
                          <TableRow key={`${prompt.server_id}::${prompt.name}`}>
                            <TableCell className="py-3">
                              <div className="max-w-[300px]">
                                <div className="truncate font-mono text-xs font-medium text-cyan-200">{prompt.name}</div>
                                <div className="mt-0.5 line-clamp-1 text-[11px] text-slate-500">{prompt.description || "No description"}</div>
                              </div>
                            </TableCell>
                            <TableCell className="py-3 text-xs text-slate-300">{prompt.server_name || prompt.server_id}</TableCell>
                            <TableCell className="py-3">
                              {args.length > 0 ? (
                                <div className="flex flex-wrap gap-1">
                                  {args.map((arg) => (
                                    <span
                                      key={arg.name}
                                      title={arg.description}
                                      className="rounded border border-border bg-[#0b121b] px-1.5 py-0.5 font-mono text-[10px] text-slate-300"
                                    >
                                      {arg.name}
                                      {arg.required && <span className="ml-0.5 text-rose-300">*</span>}
                                    </span>
                                  ))}
                                </div>
                              ) : (
                                <span className="text-xs text-slate-600">—</span>
                              )}
                            </TableCell>
                            <TableCell className="py-3">
                              <span className={cn("text-xs", prompt.advertised ? "text-cyan-200" : "text-slate-500")}>{prompt.advertised ? "Advertised" : "Not seen"}</span>
                            </TableCell>
                            <TableCell className="py-3 font-mono text-xs text-slate-300">{prompt.observed_gets}</TableCell>
                            <TableCell className="py-3 text-[11px] text-slate-500" title={formatTimestamp(prompt.last_get_at)}>
                              {prompt.last_get_at ? formatRelative(prompt.last_get_at) : "Never"}
                            </TableCell>
                          </TableRow>
                        );
                      })}
                    </TableBody>
                  </Table>
                )}
              </Card>
            </TabsContent>

            <TabsContent value="memory">
              {filteredMemories.length === 0 ? (
                <Card>
                  <CardContent className="p-5">
                    <EmptyState
                      icon={Database}
                      title={memories.length === 0 ? "No memory integrations configured" : "No memory integrations match your search"}
                      description="Owners declare memory integrations on MCP server entries in configuration. Memory tools are listed in the Tools tab."
                    />
                  </CardContent>
                </Card>
              ) : (
                <div className="space-y-3">
                  <div className="grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-3">
                    {filteredMemories.map((mem) => {
                      const relatedTools = tools.filter((tool) => tool.memory_integration === mem.name);
                      return (
                        <Card key={`${mem.server_id}::${mem.name}`} className="transition-colors hover:border-[#2b3b50]">
                          <CardContent className="p-4">
                            <div className="flex items-start gap-3">
                              <span className="flex size-9 shrink-0 items-center justify-center rounded-lg border border-emerald-500/20 bg-emerald-500/10 text-emerald-300">
                                <Database className="size-4" />
                              </span>
                              <div className="min-w-0">
                                <div className="truncate font-mono text-sm font-semibold text-white">{mem.name}</div>
                                <div className="mt-0.5 truncate text-[11px] text-slate-500">{mem.server_name || mem.server_id}</div>
                              </div>
                            </div>
                            <p className="mt-3 text-[11px] leading-relaxed text-slate-500">
                              Configured persistent memory integration. Data is stored by the mock service and isolated by session where the tool contract requires it.
                            </p>
                            <div className="mt-3 flex flex-wrap gap-1.5 border-t border-border/70 pt-3">
                              {relatedTools.length > 0 ? (
                                relatedTools.map((tool) => (
                                  <button
                                    key={tool.name}
                                    type="button"
                                    onClick={() => {
                                      setSelectedToolKey(`${tool.server_id}::${tool.name}`);
                                    }}
                                    className="cursor-pointer rounded border border-border bg-[#0b121b] px-1.5 py-0.5 font-mono text-[10px] text-slate-300 transition-colors hover:border-cyan-500/30 hover:text-cyan-200"
                                  >
                                    {tool.name}
                                  </button>
                                ))
                              ) : (
                                <span className="text-[10px] text-slate-600">No tool is explicitly labelled with this integration.</span>
                              )}
                            </div>
                          </CardContent>
                        </Card>
                      );
                    })}
                  </div>
                  <p className="text-[10px] leading-relaxed text-slate-600">
                    Memory integrations come from explicit owner configuration. AgentScope never guesses memory use from a tool name.
                  </p>
                </div>
              )}
            </TabsContent>
          </Tabs>
        </div>
      ) : !error ? (
        <EmptyState icon={Boxes} title="Inventory response was empty" description="Check the AgentScope server logs for details." />
      ) : null}

      <Sheet open={Boolean(selectedToolKey)} onOpenChange={(open) => !open && setSelectedToolKey(null)}>
        <SheetContent className="sm:max-w-[700px] lg:max-w-[780px]">
          {selectedTool ? (
            <>
              <SheetHeader>
                <div className="flex flex-wrap items-center gap-1.5">
                  <RiskBadge risk={selectedTool.owner_risk} />
                  <AuthBadge state={selectedTool.authorization?.state} />
                  <span
                    className={cn(
                      "inline-flex items-center rounded-md border px-2 py-0.5 text-[11px] font-medium",
                      selectedTool.read_only ? "border-emerald-500/25 bg-emerald-500/10 text-emerald-300" : "border-amber-500/25 bg-amber-500/10 text-amber-200",
                    )}
                  >
                    {selectedTool.read_only ? "Read-only" : "Can change state"}
                  </span>
                </div>
                <SheetTitle className="mt-2.5 break-all font-mono text-[15px]">{selectedTool.name}</SheetTitle>
                <SheetDescription>{selectedTool.description || "No description advertised or configured."}</SheetDescription>
                <div className="mt-2 flex flex-wrap items-center gap-1.5 text-[10px] text-slate-500">
                  <span className="font-mono">{selectedTool.server_id}</span>
                  <span>·</span>
                  <span className="font-mono">{selectedTool.transport || "unknown transport"}</span>
                </div>
              </SheetHeader>
              <SheetBody>
                <ToolDetailSheet tool={selectedTool} />
              </SheetBody>
            </>
          ) : (
            <>
              <SheetHeader>
                <SheetTitle>Tool detail</SheetTitle>
                <SheetDescription>This tool is no longer in the inventory.</SheetDescription>
              </SheetHeader>
              <SheetBody>
                <EmptyState icon={Wrench} title="Tool not found" description="It may have been removed by a server update or a policy reload." />
              </SheetBody>
            </>
          )}
        </SheetContent>
      </Sheet>
    </div>
  );
}
