"use client";

import Link from "next/link";
import { useMemo, useState, type FormEvent } from "react";
import { Bot, Plus, RefreshCw, Search, Users, X } from "lucide-react";
import { PageHeader } from "@/components/page-header";
import { EmptyState, ErrorBanner, Notice, Spinner, TableSkeleton } from "@/components/states";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Sheet, SheetBody, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Textarea, Label } from "@/components/ui/textarea";
import { api, errorMessage } from "@/lib/api";
import { formatRelative, formatTimestamp } from "@/lib/format";
import { useDebouncedValue, useLoader } from "@/lib/hooks";
import { agentAuthMeta, agentStatusMeta } from "@/lib/identity";
import type { AgentRecord } from "@/lib/types";
import { cn } from "@/lib/utils";
import { useLiveRefresh } from "@/lib/ws";

const STATUS_OPTIONS = [
  { value: "all", label: "All statuses" },
  { value: "active", label: "Active" },
  { value: "unprovisioned", label: "No credential" },
  { value: "disabled", label: "Disabled" },
  { value: "expired", label: "Expired" },
  { value: "unregistered", label: "Observed (not registered)" },
];

function StatusBadge({ agent }: { agent: AgentRecord }) {
  const meta = agentStatusMeta(agent.status);
  return (
    <span className={cn("inline-flex items-center gap-1.5 whitespace-nowrap rounded-md border px-2 py-0.5 text-[11px] font-medium", meta.tone)}>
      <span className={cn("size-1.5 rounded-full", meta.dot)} aria-hidden="true" />
      {meta.label}
    </span>
  );
}

function AuthBadge({ agent }: { agent: AgentRecord }) {
  const meta = agentAuthMeta(agent.auth_status);
  return (
    <span className={cn("inline-flex items-center gap-1.5 whitespace-nowrap rounded-md border px-2 py-0.5 text-[11px] font-medium", meta.tone)}>
      <span className={cn("size-1.5 rounded-full", meta.dot)} aria-hidden="true" />
      {meta.label}
    </span>
  );
}

interface RegisterForm {
  name: string;
  description: string;
  role: string;
  owner: string;
  tags: string;
  expiresAt: string;
  requestQuota: string;
  sessionBudget: string;
}

const EMPTY_FORM: RegisterForm = {
  name: "",
  description: "",
  role: "",
  owner: "",
  tags: "",
  expiresAt: "",
  requestQuota: "0",
  sessionBudget: "0",
};

export default function AgentsPage() {
  const { data, error, loading, refreshing, reload, retry } = useLoader((signal) => api.agents({}, signal), [], { intervalMs: 30000 });
  useLiveRefresh(reload, ["agent.updated", "permission.updated"], 450);

  const [search, setSearch] = useState("");
  const debouncedSearch = useDebouncedValue(search, 200);
  const [statusFilter, setStatusFilter] = useState("all");
  const [roleFilter, setRoleFilter] = useState("all");

  const [sheetOpen, setSheetOpen] = useState(false);
  const [form, setForm] = useState<RegisterForm>(EMPTY_FORM);
  const [submitting, setSubmitting] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);
  const [createdName, setCreatedName] = useState<string | null>(null);

  const allItems = useMemo(() => data?.items ?? [], [data]);
  const roles = data?.roles ?? [];

  const stats = useMemo(() => {
    const registered = allItems.filter((a) => a.registered);
    return {
      total: allItems.length,
      registered: registered.length,
      activeCredentials: registered.filter((a) => a.credential.configured && a.status === "active").length,
      blocked: registered.filter((a) => a.status === "disabled" || a.status === "expired").length,
      observed: allItems.filter((a) => !a.registered).length,
    };
  }, [allItems]);

  const filtered = useMemo(() => {
    const q = debouncedSearch.trim().toLowerCase();
    return allItems.filter((agent) => {
      if (statusFilter !== "all" && agent.status !== statusFilter) return false;
      if (roleFilter !== "all" && agent.role !== roleFilter) return false;
      if (!q) return true;
      return [agent.id, agent.name, agent.description, agent.owner, agent.role, ...(agent.tags ?? [])].join(" ").toLowerCase().includes(q);
    });
  }, [allItems, statusFilter, roleFilter, debouncedSearch]);

  const filtersActive = Boolean(search || statusFilter !== "all" || roleFilter !== "all");

  const openSheet = () => {
    setForm({ ...EMPTY_FORM, role: roles.includes("analyst") ? "analyst" : (roles[0] ?? "analyst") });
    setFormError(null);
    setSheetOpen(true);
  };

  const submit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (!form.name.trim()) {
      setFormError("Name is required.");
      return;
    }
    if (!form.role) {
      setFormError("Select a policy role.");
      return;
    }
    const quota = Number(form.requestQuota || "0");
    const budget = Number(form.sessionBudget || "0");
    if (!Number.isInteger(quota) || quota < 0 || !Number.isInteger(budget) || budget < 0) {
      setFormError("Request quota and session budget must be non-negative whole numbers.");
      return;
    }
    setSubmitting(true);
    setFormError(null);
    try {
      const payload = {
        name: form.name.trim(),
        description: form.description.trim(),
        role: form.role,
        owner: form.owner.trim(),
        tags: form.tags
          .split(",")
          .map((t) => t.trim())
          .filter(Boolean),
        expires_at: form.expiresAt ? new Date(form.expiresAt).toISOString() : undefined,
        request_quota: quota,
        session_budget: budget,
      };
      const created = await api.createAgent(payload);
      setSheetOpen(false);
      setCreatedName(created.name);
      reload();
    } catch (err) {
      setFormError(errorMessage(err));
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div>
      <PageHeader
        kicker="Trusted identity"
        icon={Bot}
        title="Agents"
        description="Register agent identities, assign server-side policy roles, and manage credentials that authenticate agent traffic. Observed, unregistered agents come from captured traffic."
        actions={
          <>
            <Button variant="outline" size="sm" onClick={reload} disabled={refreshing || loading} aria-label="Refresh agents">
              <RefreshCw className={refreshing ? "animate-spin" : ""} />
              Refresh
            </Button>
            <Button size="sm" onClick={openSheet}>
              <Plus />
              Register agent
            </Button>
          </>
        }
      />

      {createdName && (
        <Notice tone="success" title="Agent registered" className="mb-4" action={<Button variant="ghost" size="sm" onClick={() => setCreatedName(null)} aria-label="Dismiss registration notice"><X /></Button>}>
          {createdName} is registered without a credential. Open the agent to issue one.
        </Notice>
      )}
      {error && <ErrorBanner message={error} title={data ? "Agent refresh failed" : "Could not load agents"} onRetry={retry} className="mb-4" />}

      {loading && !data ? (
        <TableSkeleton rows={5} />
      ) : (
        <>
          <div className="mb-4 grid grid-cols-2 gap-3 lg:grid-cols-4">
            {[
              { label: "Registered agents", value: stats.registered, hint: `${stats.total} total identities` },
              { label: "Credential active", value: stats.activeCredentials, hint: "Registered agents with an active credential" },
              { label: "Disabled or expired", value: stats.blocked, hint: "Authenticated calls are rejected" },
              { label: "Observed agents", value: stats.observed, hint: "Seen in traffic, not registered" },
            ].map((tile) => (
              <div key={tile.label} className="rounded-xl border border-border bg-card p-4">
                <div className="text-[10px] font-semibold uppercase tracking-[0.14em] text-slate-500">{tile.label}</div>
                <div className="mt-2 font-mono text-2xl font-semibold text-white">{tile.value}</div>
                <div className="mt-1 text-[11px] text-slate-500">{tile.hint}</div>
              </div>
            ))}
          </div>

          <Card>
            <CardHeader className="gap-3">
              <div>
                <CardTitle>Agent registry</CardTitle>
                <CardDescription className="mt-1">
                  {data ? `${filtered.length} of ${data.total} ${data.total === 1 ? "agent" : "agents"}` : "Loading agents…"}
                </CardDescription>
              </div>
              <div className="flex flex-col gap-2 lg:flex-row lg:items-center">
                <div className="relative min-w-0 flex-1">
                  <Search className="pointer-events-none absolute left-3 top-1/2 size-4 -translate-y-1/2 text-slate-500" />
                  <Input
                    value={search}
                    onChange={(event) => setSearch(event.target.value)}
                    placeholder="Search name, id, owner, role, tag…"
                    className="pl-9 pr-9"
                    aria-label="Search agents"
                  />
                  {search && (
                    <button
                      type="button"
                      onClick={() => setSearch("")}
                      className="absolute right-2.5 top-1/2 -translate-y-1/2 cursor-pointer rounded p-1 text-slate-500 hover:text-slate-200"
                      aria-label="Clear agent search"
                    >
                      <X className="size-3.5" />
                    </button>
                  )}
                </div>
                <Select value={statusFilter} onValueChange={setStatusFilter}>
                  <SelectTrigger className="w-full lg:w-[200px]" aria-label="Filter agents by status">
                    <SelectValue placeholder="All statuses" />
                  </SelectTrigger>
                  <SelectContent>
                    {STATUS_OPTIONS.map((option) => (
                      <SelectItem key={option.value} value={option.value}>
                        {option.label}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
                <Select value={roleFilter} onValueChange={setRoleFilter}>
                  <SelectTrigger className="w-full lg:w-[160px]" aria-label="Filter agents by role">
                    <SelectValue placeholder="All roles" />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="all">All roles</SelectItem>
                    {roles.map((role) => (
                      <SelectItem key={role} value={role}>
                        {role}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
                {filtersActive && (
                  <Button
                    variant="ghost"
                    size="sm"
                    onClick={() => {
                      setSearch("");
                      setStatusFilter("all");
                      setRoleFilter("all");
                    }}
                  >
                    Clear filters
                  </Button>
                )}
              </div>
            </CardHeader>
            <CardContent>
              {allItems.length === 0 ? (
                <EmptyState
                  icon={Users}
                  title="No agents registered"
                  description="Register an agent to assign a server-side policy role and issue an agent credential."
                  className="min-h-[220px]"
                  action={
                    <Button size="sm" onClick={openSheet}>
                      <Plus />
                      Register agent
                    </Button>
                  }
                />
              ) : filtered.length === 0 ? (
                <EmptyState icon={Search} title="No agents match these filters" description="Adjust the search text, status, or role filter." className="min-h-[200px]" />
              ) : (
                <div className="overflow-x-auto">
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead>Agent</TableHead>
                        <TableHead>Role</TableHead>
                        <TableHead>Status</TableHead>
                        <TableHead>Authentication</TableHead>
                        <TableHead>Owner</TableHead>
                        <TableHead>Last seen</TableHead>
                        <TableHead>Tags</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {filtered.map((agent) => (
                        <TableRow key={agent.id} aria-label={`Open agent ${agent.name}`}>
                          <TableCell>
                            <Link
                              href={`/agents/detail?id=${encodeURIComponent(agent.id)}`}
                              className="group block outline-none focus-visible:ring-2 focus-visible:ring-ring/60 rounded"
                            >
                              <span className="font-medium text-slate-100 group-hover:text-cyan-200">{agent.name}</span>
                              <span className="mt-0.5 block font-mono text-[10px] text-slate-500">{agent.id}</span>
                            </Link>
                          </TableCell>
                          <TableCell>
                            <span className="rounded-md border border-violet-500/25 bg-violet-500/10 px-2 py-0.5 font-mono text-[11px] text-violet-200">{agent.role || "—"}</span>
                          </TableCell>
                          <TableCell>
                            <StatusBadge agent={agent} />
                          </TableCell>
                          <TableCell>
                            <AuthBadge agent={agent} />
                            {agent.credential.prefix && (
                              <span className="mt-1 block font-mono text-[10px] text-slate-500">{agent.credential.prefix}…</span>
                            )}
                          </TableCell>
                          <TableCell className="text-xs text-slate-300">{agent.owner || "—"}</TableCell>
                          <TableCell className="whitespace-nowrap text-xs text-slate-400" title={formatTimestamp(agent.last_seen)}>
                            {formatRelative(agent.last_seen)}
                          </TableCell>
                          <TableCell>
                            <div className="flex flex-wrap gap-1">
                              {(agent.tags ?? []).length === 0 ? (
                                <span className="text-xs text-slate-600">—</span>
                              ) : (
                                agent.tags.map((tag) => (
                                  <span key={tag} className="rounded border border-border bg-[#0a1018] px-1.5 py-0.5 text-[10px] text-slate-300">
                                    {tag}
                                  </span>
                                ))
                              )}
                            </div>
                          </TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                </div>
              )}
            </CardContent>
          </Card>
        </>
      )}

      <Sheet open={sheetOpen} onOpenChange={setSheetOpen}>
        <SheetContent>
          <SheetHeader>
            <SheetTitle>Register agent</SheetTitle>
            <SheetDescription>
              The agent gets a permanent ID and a role evaluated by the active policy. Credentials are issued separately and shown once.
            </SheetDescription>
          </SheetHeader>
          <SheetBody>
            <form id="register-agent-form" onSubmit={submit} className="space-y-4">
              {formError && (
                <div role="alert" className="rounded-lg border border-red-500/25 bg-red-500/[0.07] px-3 py-2 text-xs text-red-200">
                  {formError}
                </div>
              )}
              <div>
                <Label htmlFor="agent-name">Display name</Label>
                <Input
                  id="agent-name"
                  className="mt-1.5"
                  value={form.name}
                  onChange={(event) => setForm((prev) => ({ ...prev, name: event.target.value }))}
                  placeholder="Support Copilot"
                  maxLength={120}
                  required
                />
              </div>
              <div>
                <Label htmlFor="agent-description">Description</Label>
                <Textarea
                  id="agent-description"
                  className="mt-1.5"
                  value={form.description}
                  onChange={(event) => setForm((prev) => ({ ...prev, description: event.target.value }))}
                  placeholder="What this agent does and which workflow it owns."
                  maxLength={1000}
                />
              </div>
              <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                <div>
                  <Label htmlFor="agent-role">Policy role</Label>
                  <Select value={form.role} onValueChange={(value) => setForm((prev) => ({ ...prev, role: value }))}>
                    <SelectTrigger id="agent-role" className="mt-1.5" aria-label="Policy role">
                      <SelectValue placeholder="Select a role" />
                    </SelectTrigger>
                    <SelectContent>
                      {roles.map((role) => (
                        <SelectItem key={role} value={role}>
                          {role}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                  <p className="mt-1 text-[11px] text-slate-500">Roles come from the server policy. Request headers never set roles.</p>
                </div>
                <div>
                  <Label htmlFor="agent-owner">Owner</Label>
                  <Input
                    id="agent-owner"
                    className="mt-1.5"
                    value={form.owner}
                    onChange={(event) => setForm((prev) => ({ ...prev, owner: event.target.value }))}
                    placeholder="Defaults to the signed-in operator"
                    maxLength={120}
                  />
                </div>
              </div>
              <div>
                <Label htmlFor="agent-tags">Tags</Label>
                <Input
                  id="agent-tags"
                  className="mt-1.5"
                  value={form.tags}
                  onChange={(event) => setForm((prev) => ({ ...prev, tags: event.target.value }))}
                  placeholder="support, production"
                />
                <p className="mt-1 text-[11px] text-slate-500">Comma separated. Up to 20 tags.</p>
              </div>
              <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                <div>
                  <Label htmlFor="agent-expires">Expires at (optional)</Label>
                  <Input
                    id="agent-expires"
                    type="datetime-local"
                    className="mt-1.5"
                    value={form.expiresAt}
                    onChange={(event) => setForm((prev) => ({ ...prev, expiresAt: event.target.value }))}
                  />
                </div>
                <div>
                  <Label htmlFor="agent-quota">Request quota per minute (0 = unlimited)</Label>
                  <Input
                    id="agent-quota"
                    type="number"
                    min={0}
                    max={1000000}
                    className="mt-1.5"
                    value={form.requestQuota}
                    onChange={(event) => setForm((prev) => ({ ...prev, requestQuota: event.target.value }))}
                  />
                </div>
                <div>
                  <Label htmlFor="agent-budget">Session tool-call budget (0 = unlimited)</Label>
                  <Input
                    id="agent-budget"
                    type="number"
                    min={0}
                    max={1000000}
                    className="mt-1.5"
                    value={form.sessionBudget}
                    onChange={(event) => setForm((prev) => ({ ...prev, sessionBudget: event.target.value }))}
                  />
                </div>
              </div>
            </form>
            <div className="mt-5 flex flex-wrap items-center justify-end gap-2 border-t border-border pt-4">
              <Button variant="outline" size="sm" onClick={() => setSheetOpen(false)} disabled={submitting}>
                Cancel
              </Button>
              <Button size="sm" type="submit" form="register-agent-form" disabled={submitting}>
                {submitting ? <Spinner /> : <Plus />}
                Register agent
              </Button>
            </div>
          </SheetBody>
        </SheetContent>
      </Sheet>
    </div>
  );
}
