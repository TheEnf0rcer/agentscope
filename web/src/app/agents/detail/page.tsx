"use client";

import Link from "next/link";
import { useEffect, useMemo, useState, type FormEvent } from "react";
import {
  ArrowLeft,
  Ban,
  Bot,
  Check,
  CircleCheck,
  Copy,
  ExternalLink,
  KeyRound,
  Pencil,
  Power,
  RefreshCw,
  RotateCcw,
  ShieldAlert,
  Trash2,
} from "lucide-react";
import { FindingStatusBadge, SeverityBadge } from "@/components/badges";
import { PageHeader } from "@/components/page-header";
import { EmptyState, ErrorBanner, Notice, Spinner } from "@/components/states";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Sheet, SheetBody, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Label, Textarea } from "@/components/ui/textarea";
import { api, errorMessage } from "@/lib/api";
import { formatDuration, formatRelative, formatTime, formatTimestamp } from "@/lib/format";
import { useLoader, useUrlParam } from "@/lib/hooks";
import {
  agentAuthMeta,
  agentStatusMeta,
  auditActionMeta,
  permissionStateMeta,
  shortHash,
} from "@/lib/identity";
import type {
  AgentDetailRecord,
  AgentListResponse,
  AuditEntry,
  AuditListResponse,
  FindingsResponse,
  PermissionMatrix,
  TrafficListResponse,
} from "@/lib/types";
import { cn } from "@/lib/utils";
import { useLiveRefresh } from "@/lib/ws";

interface DetailBundle {
  agent: AgentDetailRecord;
  activity: AuditListResponse;
  matrix: PermissionMatrix;
  findings: FindingsResponse;
  traffic: TrafficListResponse;
  list: AgentListResponse;
}

function Badge({ label, tone, dot }: { label: string; tone: string; dot?: string }) {
  return (
    <span className={cn("inline-flex items-center gap-1.5 whitespace-nowrap rounded-md border px-2 py-0.5 text-[11px] font-medium", tone)}>
      {dot && <span className={cn("size-1.5 rounded-full", dot)} aria-hidden="true" />}
      {label}
    </span>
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

function toLocalInput(iso?: string | null): string {
  if (!iso) return "";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "";
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

function EditAgentSheet({
  agent,
  roles,
  open,
  onOpenChange,
  onSaved,
}: {
  agent: AgentDetailRecord;
  roles: string[];
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onSaved: () => void;
}) {
  const [name, setName] = useState(agent.name);
  const [description, setDescription] = useState(agent.description);
  const [role, setRole] = useState(agent.role);
  const [owner, setOwner] = useState(agent.owner);
  const [tags, setTags] = useState((agent.tags ?? []).join(", "));
  const [expiresAt, setExpiresAt] = useState(toLocalInput(agent.expires_at));
  const [requestQuota, setRequestQuota] = useState(String(agent.request_quota ?? 0));
  const [sessionBudget, setSessionBudget] = useState(String(agent.session_budget ?? 0));
  const [busy, setBusy] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);

  useEffect(() => {
    if (!open) return;
    setName(agent.name);
    setDescription(agent.description);
    setRole(agent.role);
    setOwner(agent.owner);
    setTags((agent.tags ?? []).join(", "));
    setExpiresAt(toLocalInput(agent.expires_at));
    setRequestQuota(String(agent.request_quota ?? 0));
    setSessionBudget(String(agent.session_budget ?? 0));
    setFormError(null);
  }, [open, agent]);

  const submit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const quota = Number(requestQuota || "0");
    const budget = Number(sessionBudget || "0");
    if (!name.trim()) {
      setFormError("Name is required.");
      return;
    }
    if (!Number.isInteger(quota) || quota < 0 || !Number.isInteger(budget) || budget < 0) {
      setFormError("Request quota and session budget must be non-negative whole numbers.");
      return;
    }
    setBusy(true);
    setFormError(null);
    try {
      await api.updateAgent(agent.id, {
        name: name.trim(),
        description: description.trim(),
        role,
        owner: owner.trim(),
        tags: tags
          .split(",")
          .map((t) => t.trim())
          .filter(Boolean),
        expires_at: expiresAt ? new Date(expiresAt).toISOString() : "",
        request_quota: quota,
        session_budget: budget,
      });
      onOpenChange(false);
      onSaved();
    } catch (err) {
      setFormError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Sheet open={open} onOpenChange={onOpenChange}>
      <SheetContent>
        <SheetHeader>
          <SheetTitle>Edit agent</SheetTitle>
          <SheetDescription>A role change takes effect on the next agent request and records a permission snapshot with drift.</SheetDescription>
        </SheetHeader>
        <SheetBody>
          <form id="edit-agent-form" onSubmit={submit} className="space-y-4">
            {formError && (
              <div role="alert" className="rounded-lg border border-red-500/25 bg-red-500/[0.07] px-3 py-2 text-xs text-red-200">
                {formError}
              </div>
            )}
            <div>
              <Label htmlFor="edit-agent-name">Display name</Label>
              <Input id="edit-agent-name" className="mt-1.5" value={name} onChange={(e) => setName(e.target.value)} maxLength={120} required />
            </div>
            <div>
              <Label htmlFor="edit-agent-description">Description</Label>
              <Textarea id="edit-agent-description" className="mt-1.5" value={description} onChange={(e) => setDescription(e.target.value)} maxLength={1000} />
            </div>
            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <div>
                <Label htmlFor="edit-agent-role">Policy role</Label>
                <Select value={role} onValueChange={setRole}>
                  <SelectTrigger id="edit-agent-role" className="mt-1.5" aria-label="Edit policy role">
                    <SelectValue placeholder="Select a role" />
                  </SelectTrigger>
                  <SelectContent>
                    {Array.from(new Set([role, ...roles].filter(Boolean))).map((r) => (
                      <SelectItem key={r} value={r}>
                        {r}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
              <div>
                <Label htmlFor="edit-agent-owner">Owner</Label>
                <Input id="edit-agent-owner" className="mt-1.5" value={owner} onChange={(e) => setOwner(e.target.value)} maxLength={120} />
              </div>
            </div>
            <div>
              <Label htmlFor="edit-agent-tags">Tags</Label>
              <Input id="edit-agent-tags" className="mt-1.5" value={tags} onChange={(e) => setTags(e.target.value)} />
            </div>
            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <div>
                <Label htmlFor="edit-agent-expires">Expires at (clear to remove expiry)</Label>
                <Input id="edit-agent-expires" type="datetime-local" className="mt-1.5" value={expiresAt} onChange={(e) => setExpiresAt(e.target.value)} />
              </div>
              <div>
                <Label htmlFor="edit-agent-quota">Request quota per minute (0 = unlimited)</Label>
                <Input id="edit-agent-quota" type="number" min={0} max={1000000} className="mt-1.5" value={requestQuota} onChange={(e) => setRequestQuota(e.target.value)} />
              </div>
              <div>
                <Label htmlFor="edit-agent-budget">Session tool-call budget (0 = unlimited)</Label>
                <Input id="edit-agent-budget" type="number" min={0} max={1000000} className="mt-1.5" value={sessionBudget} onChange={(e) => setSessionBudget(e.target.value)} />
              </div>
            </div>
          </form>
          <div className="mt-5 flex flex-wrap items-center justify-end gap-2 border-t border-border pt-4">
            <Button variant="outline" size="sm" onClick={() => onOpenChange(false)} disabled={busy}>
              Cancel
            </Button>
            <Button size="sm" type="submit" form="edit-agent-form" disabled={busy}>
              {busy ? <Spinner /> : <Check />}
              Save changes
            </Button>
          </div>
        </SheetBody>
      </SheetContent>
    </Sheet>
  );
}

function activityGroup(action: string): string {
  if (action.startsWith("agent.credential_")) return "credentials";
  if (action === "agent.auth_failed") return "auth_failed";
  if (action === "agent.registered") return "registration";
  return "configuration";
}

function ActivityDetails({ entry }: { entry: AuditEntry }) {
  const d = entry.details ?? {};
  const parts: string[] = [];
  if (typeof d.previous_role === "string" && typeof d.new_role === "string") parts.push(`role: ${d.previous_role} → ${d.new_role}`);
  if (typeof d.role === "string" && d.role) parts.push(`role: ${d.role}`);
  if (Array.isArray(d.fields) && d.fields.length > 0) parts.push(`fields: ${d.fields.join(", ")}`);
  if (typeof d.credential_prefix === "string" && d.credential_prefix) parts.push(`prefix: ${d.credential_prefix}…`);
  if (typeof d.reason === "string" && d.reason) parts.push(`reason: ${d.reason}`);
  if (typeof d.enabled === "boolean") parts.push(d.enabled ? "enabled" : "disabled");
  return <span className="text-[11px] text-slate-400">{parts.join(" · ") || "—"}</span>;
}

export default function AgentDetailPage() {
  const [agentId, , ready] = useUrlParam("id");
  const { data, error, loading, refreshing, reload, retry } = useLoader<DetailBundle | null>(
    async (signal) => {
      if (!agentId) return null;
      const [agent, activity, matrix, findings, traffic, list] = await Promise.all([
        api.agent(agentId, signal),
        api.agentActivity(agentId, { limit: 200 }, signal),
        api.permissionMatrix(signal),
        api.findings({ agent: agentId, limit: 100 }, signal),
        api.traffic({ agent: agentId, limit: 25 }, signal),
        api.agents({}, signal),
      ]);
      return { agent, activity, matrix, findings, traffic, list };
    },
    [agentId, ready],
    { intervalMs: 30000 },
  );
  useLiveRefresh(reload, ["agent.updated", "permission.updated", "audit.created", "finding.created", "finding.updated", "traffic.created"], 600);

  const [editOpen, setEditOpen] = useState(false);
  const [enableBusy, setEnableBusy] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);
  const [actionMessage, setActionMessage] = useState<string | null>(null);

  const [credBusy, setCredBusy] = useState<string | null>(null);
  const [credError, setCredError] = useState<string | null>(null);
  const [revealed, setRevealed] = useState<{ credential: string; notice: string } | null>(null);
  const [copied, setCopied] = useState(false);
  const [confirmRevoke, setConfirmRevoke] = useState(false);
  const [activityFilter, setActivityFilter] = useState("all");

  useEffect(() => {
    setRevealed(null);
    setCredError(null);
    setActionError(null);
    setActionMessage(null);
    setCopied(false);
    setConfirmRevoke(false);
    setActivityFilter("all");
  }, [agentId]);

  const agent = data?.agent ?? null;

  const agentCells = useMemo(() => {
    if (!data || !agentId) return [];
    return data.matrix.cells.filter((cell) => cell.agent_id === agentId);
  }, [data, agentId]);

  const sortedActivity = useMemo(() => {
    const items = data?.activity.items ?? [];
    const filtered = activityFilter === "all" ? items : items.filter((entry) => activityGroup(entry.action) === activityFilter);
    return [...filtered].sort((a, b) => new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime());
  }, [data, activityFilter]);

  const toggleEnabled = async () => {
    if (!agent) return;
    setEnableBusy(true);
    setActionError(null);
    try {
      await api.setAgentEnabled(agent.id, !agent.enabled);
      setActionMessage(agent.enabled ? "Agent disabled. Authenticated calls now return HTTP 403." : "Agent enabled. Its active credential can authenticate again.");
      reload();
    } catch (err) {
      setActionError(errorMessage(err));
    } finally {
      setEnableBusy(false);
    }
  };

  const issueCredential = async () => {
    if (!agent) return;
    setCredBusy("issue");
    setCredError(null);
    setCopied(false);
    try {
      const res = await api.issueAgentCredential(agent.id);
      setRevealed({ credential: res.credential, notice: res.notice });
      setActionMessage("Credential issued. Copy it now; it is shown only once.");
      reload();
    } catch (err) {
      setCredError(errorMessage(err));
    } finally {
      setCredBusy(null);
    }
  };

  const rotateCredential = async () => {
    if (!agent) return;
    setCredBusy("rotate");
    setCredError(null);
    setCopied(false);
    try {
      const res = await api.rotateAgentCredential(agent.id);
      setRevealed({ credential: res.credential, notice: res.notice });
      setActionMessage("Credential rotated. The previous credential no longer authenticates.");
      reload();
    } catch (err) {
      setCredError(errorMessage(err));
    } finally {
      setCredBusy(null);
    }
  };

  const revokeCredential = async () => {
    if (!agent) return;
    setCredBusy("revoke");
    setCredError(null);
    try {
      await api.revokeAgentCredential(agent.id);
      setConfirmRevoke(false);
      setRevealed(null);
      setActionMessage("Credential revoked. Calls with the old credential now fail with HTTP 401.");
      reload();
    } catch (err) {
      setCredError(errorMessage(err));
      setConfirmRevoke(false);
    } finally {
      setCredBusy(null);
    }
  };

  const copyCredential = async () => {
    if (!revealed) return;
    try {
      await navigator.clipboard.writeText(revealed.credential);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 2000);
    } catch {
      setCopied(false);
    }
  };

  if (!ready) {
    return (
      <div className="flex items-center justify-center gap-2 py-20 text-xs text-slate-400">
        <Spinner className="size-4 text-cyan-300" />
        Loading agent…
      </div>
    );
  }

  if (!agentId) {
    return (
      <div>
        <PageHeader kicker="Agent identity" icon={Bot} title="Agent detail" description="Select an agent from the registry to view its identity, credentials, permissions, and activity." />
        <EmptyState
          icon={Bot}
          title="No agent selected"
          description="Open an agent from the registry to inspect its registry record and credential lifecycle."
          action={
            <Button size="sm" asChild>
              <Link href="/agents">
                <ArrowLeft />
                Back to agents
              </Link>
            </Button>
          }
          className="min-h-[240px]"
        />
      </div>
    );
  }

  if (loading && !data) {
    return (
      <div>
        <PageHeader kicker="Agent identity" icon={Bot} title="Agent detail" description="Loading agent record…" />
        <div className="flex items-center justify-center gap-2 py-20 text-xs text-slate-400">
          <Spinner className="size-4 text-cyan-300" />
          Loading agent…
        </div>
      </div>
    );
  }

  if (!agent) {
    return (
      <div>
        <PageHeader
          kicker="Agent identity"
          icon={Bot}
          title="Agent detail"
          actions={
            <Button variant="outline" size="sm" asChild>
              <Link href="/agents">
                <ArrowLeft />
                Back to agents
              </Link>
            </Button>
          }
        />
        <ErrorBanner message={error ?? "Agent not found."} title="Could not load agent" onRetry={retry} />
      </div>
    );
  }

  const statusMeta = agentStatusMeta(agent.status);
  const authMeta = agentAuthMeta(agent.auth_status);
  const stats = agent.stats;
  const roles = data?.list.roles ?? [];

  return (
    <div>
      <PageHeader
        kicker="Agent identity"
        icon={Bot}
        title={agent.name}
        description={
          <>
            <span className="font-mono text-xs text-slate-500">{agent.id}</span>
            {agent.description ? <span className="mt-1 block">{agent.description}</span> : null}
          </>
        }
        actions={
          <>
            <Button variant="outline" size="sm" asChild>
              <Link href="/agents">
                <ArrowLeft />
                All agents
              </Link>
            </Button>
            <Button variant="outline" size="sm" onClick={reload} disabled={refreshing || loading} aria-label="Refresh agent">
              <RefreshCw className={refreshing ? "animate-spin" : ""} />
              Refresh
            </Button>
            {agent.registered && (
              <>
                <Button variant="secondary" size="sm" onClick={() => setEditOpen(true)}>
                  <Pencil />
                  Edit agent
                </Button>
                <Button variant={agent.enabled ? "outline" : "success"} size="sm" onClick={() => void toggleEnabled()} disabled={enableBusy}>
                  {enableBusy ? <Spinner /> : agent.enabled ? <Ban /> : <Power />}
                  {agent.enabled ? "Disable" : "Enable"}
                </Button>
              </>
            )}
          </>
        }
      />

      {error && <ErrorBanner message={error} title="Agent refresh failed" onRetry={retry} className="mb-4" />}
      {actionError && <ErrorBanner message={actionError} title="Action failed" className="mb-4" />}
      {actionMessage && (
        <Notice tone="success" title="Agent updated" className="mb-4">
          {actionMessage}
        </Notice>
      )}
      {!agent.registered && (
        <Notice tone="warning" icon={ShieldAlert} title="Observed agent, not registered" className="mb-4">
          This identity appears only in captured traffic. Register the agent to assign a server-side role, enforce its identity, and issue credentials.
        </Notice>
      )}

      <div className="mb-5 grid grid-cols-2 gap-3 lg:grid-cols-5">
        {[
          { label: "Captured requests", value: stats.traffic_total, hint: "All traffic for this agent" },
          { label: "Tool calls", value: stats.tool_calls, hint: `${stats.blocked_calls} blocked by policy` },
          { label: "Findings", value: stats.findings_total, hint: `${stats.open_findings} open or triaged` },
          { label: "Registered", value: agent.created_at ? formatTimestamp(agent.created_at) : "—", hint: `Role: ${agent.role || "—"}` },
          { label: "Last seen", value: formatRelative(agent.last_seen), hint: agent.credential.last_used_at ? `Credential used ${formatRelative(agent.credential.last_used_at)}` : "Credential not used yet" },
        ].map((tile) => (
          <div key={tile.label} className="rounded-xl border border-border bg-card p-4">
            <div className="text-[10px] font-semibold uppercase tracking-[0.14em] text-slate-500">{tile.label}</div>
            <div className="mt-2 truncate text-lg font-semibold text-white" title={String(tile.value)}>
              {tile.value}
            </div>
            <div className="mt-1 text-[11px] text-slate-500">{tile.hint}</div>
          </div>
        ))}
      </div>

      <Tabs defaultValue="overview">
        <TabsList>
          <TabsTrigger value="overview">Overview</TabsTrigger>
          <TabsTrigger value="credentials">Credentials</TabsTrigger>
          <TabsTrigger value="permissions">Permissions</TabsTrigger>
          <TabsTrigger value="activity">Activity</TabsTrigger>
          <TabsTrigger value="findings">Findings</TabsTrigger>
          <TabsTrigger value="traffic">Traffic</TabsTrigger>
        </TabsList>

        <TabsContent value="overview">
          <Card>
            <CardHeader>
              <CardTitle>Registry record</CardTitle>
              <CardDescription>Trusted attributes are stored by the server. Agent requests cannot change them.</CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <div className="flex flex-wrap items-center gap-2">
                <Badge label={statusMeta.label} tone={statusMeta.tone} dot={statusMeta.dot} />
                <Badge label={authMeta.label} tone={authMeta.tone} dot={authMeta.dot} />
                <Badge label={agent.enabled ? "Enabled" : "Disabled"} tone={agent.enabled ? "border-emerald-500/25 bg-emerald-500/10 text-emerald-200" : "border-slate-500/35 bg-slate-600/15 text-slate-300"} />
                {!agent.registered && <Badge label="Observed only" tone="border-amber-500/30 bg-amber-500/10 text-amber-200" />}
              </div>
              <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2 xl:grid-cols-4">
                <MetaTile label="Immutable ID">
                  <span className="break-all font-mono text-[11px]">{agent.id}</span>
                </MetaTile>
                <MetaTile label="Policy role">
                  {agent.role ? (
                    <span className="rounded-md border border-violet-500/25 bg-violet-500/10 px-2 py-0.5 font-mono text-[11px] text-violet-200">{agent.role}</span>
                  ) : (
                    "—"
                  )}
                </MetaTile>
                <MetaTile label="Owner">{agent.owner || "—"}</MetaTile>
                <MetaTile label="Tags">
                  {(agent.tags ?? []).length ? (
                    <span className="flex flex-wrap gap-1">
                      {agent.tags.map((tag) => (
                        <span key={tag} className="rounded border border-border bg-[#0a1018] px-1.5 py-0.5 text-[10px] text-slate-300">
                          {tag}
                        </span>
                      ))}
                    </span>
                  ) : (
                    "—"
                  )}
                </MetaTile>
                <MetaTile label="Created">{agent.created_at ? formatTimestamp(agent.created_at) : "—"}</MetaTile>
                <MetaTile label="First seen">{agent.first_seen ? formatTimestamp(agent.first_seen) : "—"}</MetaTile>
                <MetaTile label="Last seen">{agent.last_seen ? formatTimestamp(agent.last_seen) : "—"}</MetaTile>
                <MetaTile label="Expires">
                  {agent.expires_at ? (
                    <span className={agent.status === "expired" ? "text-amber-200" : ""}>{formatTimestamp(agent.expires_at)}</span>
                  ) : (
                    "No expiry"
                  )}
                </MetaTile>
                <MetaTile label="Request quota">
                  {agent.request_quota > 0 ? `${agent.request_quota} requests / minute` : "Unlimited"}
                </MetaTile>
                <MetaTile label="Session budget">
                  {agent.session_budget > 0 ? `${agent.session_budget} tool calls / session` : "Unlimited"}
                </MetaTile>
                <MetaTile label="Description" className="sm:col-span-2 xl:col-span-4">
                  {agent.description || "No description."}
                </MetaTile>
              </div>
              {agent.registered && (
                <div className="flex flex-wrap items-center gap-2 text-xs text-slate-400">
                  <Link href="/agents/matrix" className="inline-flex items-center gap-1 text-cyan-300 hover:text-cyan-200">
                    Open permission matrix
                    <ExternalLink className="size-3.5" />
                  </Link>
                  <span className="text-slate-600">·</span>
                  <Link href={`/traffic?agent=${encodeURIComponent(agent.id)}`} className="text-cyan-300 hover:text-cyan-200">
                    Traffic for this agent
                  </Link>
                  <span className="text-slate-600">·</span>
                  <Link href={`/findings?agent=${encodeURIComponent(agent.id)}`} className="text-cyan-300 hover:text-cyan-200">
                    Findings for this agent
                  </Link>
                </div>
              )}
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="credentials">
          <Card>
            <CardHeader>
              <div>
                <CardTitle>Agent credential</CardTitle>
                <CardDescription className="mt-1">
                  Agent traffic on <span className="font-mono text-[11px] text-slate-300">/mcp/*</span> and{" "}
                  <span className="font-mono text-[11px] text-slate-300">/api/v1/http-tools/*</span> authenticates with{" "}
                  <span className="font-mono text-[11px] text-slate-300">Authorization: Bearer &lt;credential&gt;</span>. Operator sessions and tokens are not
                  accepted on agent routes. Only a SHA-256 verifier is stored; the plaintext is shown once.
                </CardDescription>
              </div>
            </CardHeader>
            <CardContent className="space-y-4">
              {credError && <ErrorBanner message={credError} title="Credential action failed" />}
              {revealed && (
                <Notice tone="warning" icon={KeyRound} title="Copy this credential now — it is shown once">
                  <p>{revealed.notice}</p>
                  <div className="mt-2 flex flex-col gap-2 sm:flex-row sm:items-center">
                    <code
                      data-testid="agent-credential-value"
                      className="block flex-1 select-all break-all rounded-md border border-amber-500/25 bg-[#060a10] px-3 py-2 font-mono text-xs text-amber-100"
                    >
                      {revealed.credential}
                    </code>
                    <div className="flex shrink-0 gap-2">
                      <Button variant="secondary" size="sm" onClick={() => void copyCredential()}>
                        {copied ? <CircleCheck /> : <Copy />}
                        {copied ? "Copied" : "Copy"}
                      </Button>
                      <Button
                        variant="outline"
                        size="sm"
                        onClick={() => {
                          setRevealed(null);
                          setCopied(false);
                        }}
                      >
                        Dismiss
                      </Button>
                    </div>
                  </div>
                  <p className="mt-2 text-[11px] text-amber-100/70">This value is kept in memory only. It is not saved in browser storage and cannot be retrieved after you leave or dismiss it.</p>
                </Notice>
              )}

              {!agent.registered ? (
                <EmptyState icon={KeyRound} title="Agent is not registered" description="Register this agent before issuing credentials." />
              ) : (
                <>
                  <div className="flex flex-wrap items-center gap-2">
                    <Badge label={agent.credential.configured ? "Credential configured" : "No active credential"} tone={agent.credential.configured ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-300" : "border-slate-500/35 bg-slate-600/15 text-slate-300"} dot={agent.credential.configured ? "bg-emerald-400" : "bg-slate-400"} />
                    <Badge label={authMeta.label} tone={authMeta.tone} dot={authMeta.dot} />
                  </div>
                  <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2 xl:grid-cols-4">
                    <MetaTile label="Prefix">
                      {agent.credential.prefix ? <span className="font-mono text-[11px]">{agent.credential.prefix}…</span> : "—"}
                    </MetaTile>
                    <MetaTile label="Issued at">{agent.credential.created_at ? formatTimestamp(agent.credential.created_at) : "—"}</MetaTile>
                    <MetaTile label="Last used">{agent.credential.last_used_at ? formatTimestamp(agent.credential.last_used_at) : "Never"}</MetaTile>
                    <MetaTile label="Last revoked">{agent.credential.revoked_at ? formatTimestamp(agent.credential.revoked_at) : "—"}</MetaTile>
                  </div>
                  <div className="flex flex-wrap items-center gap-2 border-t border-border pt-4">
                    {!agent.credential.configured ? (
                      <Button size="sm" onClick={() => void issueCredential()} disabled={credBusy !== null}>
                        {credBusy === "issue" ? <Spinner /> : <KeyRound />}
                        Issue credential
                      </Button>
                    ) : (
                      <>
                        <Button variant="secondary" size="sm" onClick={() => void rotateCredential()} disabled={credBusy !== null}>
                          {credBusy === "rotate" ? <Spinner /> : <RotateCcw />}
                          Rotate credential
                        </Button>
                        <Button variant="destructive" size="sm" onClick={() => setConfirmRevoke(true)} disabled={credBusy !== null}>
                          {credBusy === "revoke" ? <Spinner /> : <Trash2 />}
                          Revoke credential
                        </Button>
                      </>
                    )}
                    {!agent.enabled && (
                      <span className="text-[11px] text-amber-200/80">The agent is disabled, so its credential cannot authenticate until you enable it.</span>
                    )}
                  </div>
                  <div className="rounded-lg border border-border/70 bg-[#080d14] p-3.5 text-[11px] leading-relaxed text-slate-400">
                    <div className="font-medium text-slate-300">Upstream credentials stay separate</div>
                    AgentScope never forwards a caller&apos;s Authorization header to upstream MCP or HTTP servers. Configure upstream credentials on the server
                    entries with <span className="font-mono text-slate-300">headers_from_env</span>.
                  </div>
                </>
              )}
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="permissions">
          <Card>
            <CardHeader>
              <div>
                <CardTitle>Effective permissions</CardTitle>
                <CardDescription className="mt-1">
                  {agentCells.length > 0
                    ? `Computed from the active policy (version ${shortHash(data?.matrix.policy_version)}, mode ${data?.matrix.policy_mode}) and the assigned role. No upstream tool is called.`
                    : "No permission matrix cells exist for this agent."}
                </CardDescription>
              </div>
              <Link href="/agents/matrix" className="inline-flex items-center gap-1 text-xs text-cyan-300 hover:text-cyan-200">
                Full matrix
                <ExternalLink className="size-3.5" />
              </Link>
            </CardHeader>
            <CardContent>
              {!agent.registered ? (
                <EmptyState icon={ShieldAlert} title="Not a registered agent" description="Only registered agents are columns in the permission matrix." />
              ) : agentCells.length === 0 ? (
                <EmptyState icon={ShieldAlert} title="No permission cells" description="The inventory may be empty. Refresh the inventory or check the policy." />
              ) : (
                <div className="overflow-x-auto">
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead>Tool</TableHead>
                        <TableHead>State</TableHead>
                        <TableHead>Decision</TableHead>
                        <TableHead>Rule</TableHead>
                        <TableHead>Conditions</TableHead>
                        <TableHead>Explanation</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {agentCells.map((cell) => {
                        const meta = permissionStateMeta(cell.state);
                        return (
                          <TableRow key={`${cell.server_id}:${cell.tool}`} aria-label={`Permission ${cell.tool} ${cell.state}`}>
                            <TableCell>
                              <div className="font-mono text-[11px] text-slate-200">{cell.tool}</div>
                              <div className="text-[10px] text-slate-500">{cell.server_id}</div>
                            </TableCell>
                            <TableCell>
                              <Badge label={meta.label} tone={meta.tone} dot={meta.dot} />
                            </TableCell>
                            <TableCell className="font-mono text-[11px] text-slate-300">{cell.decision}</TableCell>
                            <TableCell className="max-w-[220px] break-words font-mono text-[10px] text-slate-400" title={cell.rule}>
                              {cell.rule || "—"}
                            </TableCell>
                            <TableCell>
                              {cell.conditions.length === 0 ? (
                                <span className="text-[11px] text-slate-600">None</span>
                              ) : (
                                <div className="flex max-w-[240px] flex-wrap gap-1">
                                  {cell.conditions.map((c) => (
                                    <span key={c.code} title={`${c.description} If unmet: ${c.effect_if_unmet}`} className="cursor-help rounded border border-cyan-500/20 bg-cyan-500/[0.06] px-1.5 py-0.5 font-mono text-[10px] text-cyan-200/90">
                                        {c.code}
                                      </span>
                                  ))}
                                </div>
                              )}
                            </TableCell>
                            <TableCell className="max-w-[360px] text-xs leading-relaxed text-slate-400" title={cell.explanation}>
                              {cell.explanation}
                            </TableCell>
                          </TableRow>
                        );
                      })}
                    </TableBody>
                  </Table>
                </div>
              )}
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="activity">
          <Card>
            <CardHeader className="gap-3">
              <div>
                <CardTitle>Activity history</CardTitle>
                <CardDescription className="mt-1">
                  {data ? `${sortedActivity.length} of ${data.activity.total} audited events for this agent.` : "Loading activity…"}
                </CardDescription>
              </div>
              <Select value={activityFilter} onValueChange={setActivityFilter}>
                <SelectTrigger className="w-full sm:w-[220px]" aria-label="Filter agent activity">
                  <SelectValue placeholder="All activity" />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">All activity</SelectItem>
                  <SelectItem value="registration">Registration</SelectItem>
                  <SelectItem value="configuration">Configuration changes</SelectItem>
                  <SelectItem value="credentials">Credential lifecycle</SelectItem>
                  <SelectItem value="auth_failed">Authentication failures</SelectItem>
                </SelectContent>
              </Select>
            </CardHeader>
            <CardContent>
              {sortedActivity.length === 0 ? (
                <EmptyState icon={KeyRound} title="No activity in this view" description="Registration, configuration, credential and authentication events are recorded here." />
              ) : (
                <div className="overflow-x-auto">
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead>Time</TableHead>
                        <TableHead>Action</TableHead>
                        <TableHead>Actor</TableHead>
                        <TableHead>Summary</TableHead>
                        <TableHead>Details</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {sortedActivity.map((entry) => {
                        const meta = auditActionMeta(entry.action);
                        return (
                          <TableRow key={entry.id} aria-label={`Agent activity entry ${entry.action}`}>
                            <TableCell className="whitespace-nowrap font-mono text-xs text-slate-400" title={formatTimestamp(entry.timestamp)}>
                              {formatTime(entry.timestamp)}
                            </TableCell>
                            <TableCell>
                              <span className={cn("inline-flex whitespace-nowrap rounded-md border px-2 py-0.5 text-[11px] font-medium", meta.tone)}>{meta.label}</span>
                            </TableCell>
                            <TableCell>
                              <div className="text-xs text-slate-200">{entry.actor_name || entry.actor}</div>
                              {entry.actor_id && entry.actor_id !== (entry.actor_name || entry.actor) && (
                                <div className="font-mono text-[10px] text-slate-500">id: {entry.actor_id}</div>
                              )}
                            </TableCell>
                            <TableCell className="text-xs text-slate-300">{entry.summary}</TableCell>
                            <TableCell>
                              <ActivityDetails entry={entry} />
                            </TableCell>
                          </TableRow>
                        );
                      })}
                    </TableBody>
                  </Table>
                </div>
              )}
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="findings">
          <Card>
            <CardHeader>
              <div>
                <CardTitle>Agent findings</CardTitle>
                <CardDescription className="mt-1">
                  {data ? `${data.findings.total} ${data.findings.total === 1 ? "finding is" : "findings are"} associated with this agent.` : "Loading findings…"}
                </CardDescription>
              </div>
              <Link href={`/findings?agent=${encodeURIComponent(agent.id)}`} className="inline-flex items-center gap-1 text-xs text-cyan-300 hover:text-cyan-200">
                Open in Findings
                <ExternalLink className="size-3.5" />
              </Link>
            </CardHeader>
            <CardContent>
              {(data?.findings.items ?? []).length === 0 ? (
                <EmptyState icon={ShieldAlert} title="No findings for this agent" description="Findings created by the validation lab or seeded scenarios with this agent id appear here." />
              ) : (
                <div className="overflow-x-auto">
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead>Finding</TableHead>
                        <TableHead>Severity</TableHead>
                        <TableHead>Status</TableHead>
                        <TableHead>Category</TableHead>
                        <TableHead>Last seen</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {(data?.findings.items ?? []).map((finding) => (
                        <TableRow key={finding.id} aria-label={`Open finding ${finding.title}`}>
                          <TableCell>
                            <Link href={`/findings?finding=${encodeURIComponent(finding.id)}`} className="block max-w-[460px] outline-none focus-visible:ring-2 focus-visible:ring-ring/60 rounded">
                              <span className="text-xs font-medium text-slate-100 hover:text-cyan-200">{finding.title}</span>
                              <span className="mt-0.5 block font-mono text-[10px] text-slate-500">{finding.id}</span>
                            </Link>
                          </TableCell>
                          <TableCell>
                            <SeverityBadge severity={finding.severity} />
                          </TableCell>
                          <TableCell>
                            <FindingStatusBadge status={finding.status} />
                          </TableCell>
                          <TableCell className="font-mono text-[11px] text-slate-400">{finding.category || "—"}</TableCell>
                          <TableCell className="whitespace-nowrap text-xs text-slate-400" title={formatTimestamp(finding.last_seen)}>
                            {formatRelative(finding.last_seen)}
                          </TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                </div>
              )}
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="traffic">
          <Card>
            <CardHeader>
              <div>
                <CardTitle>Agent traffic</CardTitle>
                <CardDescription className="mt-1">
                  {data ? `${data.traffic.total} captured ${data.traffic.total === 1 ? "request" : "requests"} show agent id "${agent.id}".` : "Loading traffic…"}
                </CardDescription>
              </div>
              <Button variant="secondary" size="sm" asChild>
                <Link href={`/traffic?agent=${encodeURIComponent(agent.id)}`}>
                  <ExternalLink />
                  Open filtered traffic
                </Link>
              </Button>
            </CardHeader>
            <CardContent>
              {(data?.traffic.items ?? []).length === 0 ? (
                <EmptyState icon={ShieldAlert} title="No traffic for this agent" description="Requests sent with this agent's trusted identity or credential appear here." />
              ) : (
                <div className="overflow-x-auto">
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead>Time</TableHead>
                        <TableHead>Tool / method</TableHead>
                        <TableHead>Server</TableHead>
                        <TableHead>Decision</TableHead>
                        <TableHead>HTTP</TableHead>
                        <TableHead>Duration</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {(data?.traffic.items ?? []).map((item) => (
                        <TableRow key={item.id} aria-label={`Open traffic ${item.tool_name || item.method}`}>
                          <TableCell className="whitespace-nowrap font-mono text-xs text-slate-400" title={formatTimestamp(item.timestamp)}>
                            {formatTime(item.timestamp)}
                          </TableCell>
                          <TableCell>
                            <Link href={`/traffic?traffic=${encodeURIComponent(item.id)}`} className="font-mono text-[11px] text-cyan-200 hover:text-cyan-100">
                              {item.tool_name || item.method}
                            </Link>
                          </TableCell>
                          <TableCell className="font-mono text-[11px] text-slate-400">{item.server_id}</TableCell>
                          <TableCell className="text-xs text-slate-300">{item.policy_disposition || "—"}</TableCell>
                          <TableCell className="font-mono text-xs text-slate-400">{item.http_status || "—"}</TableCell>
                          <TableCell className="whitespace-nowrap font-mono text-xs text-slate-400">{formatDuration(item.duration_ms)}</TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                </div>
              )}
            </CardContent>
          </Card>
        </TabsContent>
      </Tabs>

      {agent.registered && <EditAgentSheet agent={agent} roles={roles} open={editOpen} onOpenChange={setEditOpen} onSaved={() => { setActionMessage("Agent configuration saved. A new permission snapshot was recorded."); reload(); }} />}

      <Sheet open={confirmRevoke} onOpenChange={setConfirmRevoke}>
        <SheetContent className="sm:max-w-md">
          <SheetHeader>
            <SheetTitle>Revoke credential?</SheetTitle>
            <SheetDescription>
              Calls that use this credential fail immediately with HTTP 401. This action cannot be undone. You can issue a new credential later.
            </SheetDescription>
          </SheetHeader>
          <SheetBody>
            <div className="rounded-lg border border-red-500/25 bg-red-500/[0.06] px-3.5 py-3 text-xs leading-relaxed text-red-200/80">
              Agent <span className="font-medium text-red-100">{agent.name}</span>
              {agent.credential.prefix ? (
                <>
                  {" "}
                  currently uses credential prefix <span className="font-mono">{agent.credential.prefix}…</span>.
                </>
              ) : (
                " has an active credential."
              )}{" "}
              The audit log records this revocation with your operator identity.
            </div>
            <div className="mt-5 flex flex-wrap items-center justify-end gap-2 border-t border-border pt-4">
              <Button variant="outline" size="sm" onClick={() => setConfirmRevoke(false)} disabled={credBusy !== null}>
                Cancel
              </Button>
              <Button variant="destructive" size="sm" onClick={() => void revokeCredential()} disabled={credBusy !== null}>
                {credBusy === "revoke" ? <Spinner /> : <Trash2 />}
                Confirm revoke
              </Button>
            </div>
          </SheetBody>
        </SheetContent>
      </Sheet>
    </div>
  );
}
