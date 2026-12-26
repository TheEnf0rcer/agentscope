"use client";

import { useState } from "react";
import { Download, FileJson, RefreshCw, ScrollText } from "lucide-react";
import { PageHeader } from "@/components/page-header";
import { LegacyActorBadge } from "@/components/provenance-badges";
import { EmptyState, ErrorBanner, Spinner } from "@/components/states";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { api, downloadExport, errorMessage } from "@/lib/api";
import { formatTime, formatTimestamp } from "@/lib/format";
import { useLoader } from "@/lib/hooks";
import { auditActionMeta } from "@/lib/identity";
import type { AuditEntry } from "@/lib/types";
import { cn } from "@/lib/utils";
import { useLiveRefresh } from "@/lib/ws";

const ACTION_FILTERS: Array<{ value: string; label: string }> = [
  { value: "all", label: "All" },
  { value: "approval.approved", label: "Approved calls" },
  { value: "approval.rejected", label: "Rejected calls" },
  { value: "policy.reloaded", label: "Policy reloads" },
  { value: "policy.reload_failed", label: "Failed reloads" },
  { value: "auth.login", label: "Sign-ins" },
  { value: "auth.logout", label: "Sign-outs" },
  { value: "auth.login_failed", label: "Login failures" },
  { value: "agent.registered", label: "Agent registered" },
  { value: "agent.updated", label: "Agent updated" },
  { value: "agent.role_changed", label: "Role changes" },
  { value: "agent.enabled", label: "Agent enabled" },
  { value: "agent.disabled", label: "Agent disabled" },
  { value: "agent.credential_created", label: "Credential issued" },
  { value: "agent.credential_rotated", label: "Credential rotated" },
  { value: "agent.credential_revoked", label: "Credential revoked" },
  { value: "agent.auth_failed", label: "Agent auth failures" },
  { value: "permission.snapshot_created", label: "Permission snapshots" },
];

function detailLine(entry: AuditEntry): string {
  const d = entry.details;
  if (!d || typeof d !== "object") return "";
  const parts: string[] = [];
  if (typeof d.decision === "string") parts.push(`decision: ${d.decision}`);
  if (typeof d.note === "string" && d.note) parts.push(`note: ${d.note}`);
  if (typeof d.new_hash === "string" && d.new_hash) parts.push(`new hash: ${d.new_hash.slice(0, 12)}…`);
  if (typeof d.previous_hash === "string" && d.previous_hash) parts.push(`previous hash: ${d.previous_hash.slice(0, 12)}…`);
  if (typeof d.mode === "string" && d.mode) parts.push(`mode: ${d.mode}`);
  if (typeof d.previous_role === "string" && typeof d.new_role === "string") parts.push(`role: ${d.previous_role} → ${d.new_role}`);
  if (typeof d.role === "string" && d.role) parts.push(`role: ${d.role}`);
  if (Array.isArray(d.fields) && d.fields.length > 0) parts.push(`fields: ${d.fields.join(", ")}`);
  if (typeof d.credential_prefix === "string" && d.credential_prefix) parts.push(`prefix: ${d.credential_prefix}…`);
  if (typeof d.reason === "string" && d.reason) parts.push(`reason: ${d.reason}`);
  if (typeof d.remote === "string" && d.remote) parts.push(`remote: ${d.remote}`);
  if (typeof d.changes_total === "number") parts.push(`changes: ${d.changes_total}`);
  if (typeof d.trigger === "string" && d.trigger) parts.push(`trigger: ${d.trigger}`);
  return parts.join(" · ");
}

export default function AuditPage() {
  const [action, setAction] = useState("all");
  const [exporting, setExporting] = useState<"json" | "csv" | null>(null);
  const [exportError, setExportError] = useState<string | null>(null);
  const { data, error, loading, refreshing, reload, retry } = useLoader(
    (signal) => api.audit({ action: action === "all" ? undefined : action, limit: 200 }, signal),
    [action],
    { intervalMs: 30000 },
  );
  useLiveRefresh(reload, ["audit.created", "approval.updated", "policy.updated", "agent.updated", "permission.updated"], 400);
  const items = data?.items ?? [];

  const runExport = async (format: "json" | "csv") => {
    setExporting(format);
    setExportError(null);
    try {
      const stamp = new Date().toISOString().replace(/[-:]/g, "").replace(/\.\d+Z$/, "Z");
      await downloadExport(
        "/api/v1/audit/export",
        { format, action: action === "all" ? undefined : action },
        `agentscope-audit-${stamp}.${format}`,
      );
    } catch (err) {
      setExportError(errorMessage(err));
    } finally {
      setExporting(null);
    }
  };

  return (
    <div>
      <PageHeader
        kicker="Accountability"
        icon={ScrollText}
        title="Audit log"
        description="Who approved or rejected calls, who changed the policy, and who signed in. Entries are stored by the local backend. Backfilled historical rows are marked legacy and unverified."
        actions={
          <>
            <Button variant="outline" size="sm" onClick={reload} disabled={refreshing || loading} aria-label="Refresh audit log">
              <RefreshCw className={refreshing ? "animate-spin" : ""} />
              Refresh
            </Button>
            <Button variant="secondary" size="sm" onClick={() => void runExport("json")} disabled={exporting !== null}>
              {exporting === "json" ? <Spinner /> : <FileJson />}
              Export JSON
            </Button>
            <Button size="sm" onClick={() => void runExport("csv")} disabled={exporting !== null}>
              {exporting === "csv" ? <Spinner /> : <Download />}
              Export CSV
            </Button>
          </>
        }
      />

      {exportError && <ErrorBanner message={exportError} title="Export failed" className="mb-5" />}
      {error && <ErrorBanner message={error} onRetry={retry} className="mb-5" title="Could not load the audit log" />}

      <Card>
        <CardHeader className="gap-3">
          <div>
            <CardTitle>Recorded operator actions</CardTitle>
            <CardDescription className="mt-1">
              {data ? `${data.total} ${data.total === 1 ? "entry" : "entries"}${action === "all" ? "" : " for this filter"}` : "Loading entries…"}
            </CardDescription>
          </div>
          <div className="flex flex-wrap gap-1.5" role="group" aria-label="Filter audit log by action">
            {ACTION_FILTERS.map((filter) => (
              <button
                key={filter.value}
                type="button"
                onClick={() => setAction(filter.value)}
                aria-pressed={action === filter.value}
                className={cn(
                  "rounded-full border px-3 py-1 text-xs font-medium outline-none transition-colors focus-visible:ring-2 focus-visible:ring-ring/60",
                  action === filter.value
                    ? "border-cyan-400/30 bg-cyan-500/12 text-cyan-100"
                    : "border-border bg-[#080d14] text-slate-400 hover:bg-white/[0.04] hover:text-slate-100",
                )}
              >
                {filter.label}
              </button>
            ))}
          </div>
          <p className="text-[11px] text-slate-500">Exports include up to 5000 newest entries and follow the selected action filter.</p>
        </CardHeader>
        <CardContent>
          {loading && !data ? (
            <div className="flex items-center justify-center gap-2 py-16 text-xs text-slate-400">
              <Spinner className="size-4 text-cyan-300" />
              Loading audit log…
            </div>
          ) : items.length === 0 ? (
            <EmptyState
              icon={ScrollText}
              title="No audit entries"
              description="Approvals, rejections, policy reloads and sign-ins are recorded here."
              className="min-h-[220px]"
            />
          ) : (
            <div className="overflow-x-auto">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Time</TableHead>
                    <TableHead>Actor</TableHead>
                    <TableHead>Action</TableHead>
                    <TableHead>Target</TableHead>
                    <TableHead>Details</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {items.map((entry) => {
                    const meta = auditActionMeta(entry.action);
                    const actorName = entry.actor_name || entry.actor;
                    return (
                      <TableRow key={entry.id} aria-label={`Audit entry ${entry.action} by ${actorName}`}>
                        <TableCell className="whitespace-nowrap font-mono text-xs text-slate-400" title={formatTimestamp(entry.timestamp)}>
                          {formatTime(entry.timestamp)}
                        </TableCell>
                        <TableCell>
                          <div className="font-medium text-slate-200">{actorName}</div>
                          {entry.actor_id && entry.actor_id !== actorName && (
                            <div className="font-mono text-[10px] text-slate-500">id: {entry.actor_id}</div>
                          )}
                          <LegacyActorBadge verified={entry.actor_verified} source={entry.actor_source} className="mt-1" />
                          {entry.actor_source && entry.actor_source !== "legacy_unverified" && (
                            <div className="mt-0.5 text-[10px] text-slate-600">source: {entry.actor_source}</div>
                          )}
                        </TableCell>
                        <TableCell>
                          <span className={cn("inline-flex whitespace-nowrap rounded-md border px-2 py-0.5 text-[11px] font-medium", meta.tone)}>
                            {meta.label}
                          </span>
                        </TableCell>
                        <TableCell>
                          <div className="text-xs text-slate-300">{entry.summary}</div>
                          {(entry.target_id || entry.target_type) && (
                            <div className="mt-0.5 font-mono text-[10px] text-slate-500">
                              {entry.target_type}
                              {entry.target_id ? ` · ${entry.target_id}` : ""}
                            </div>
                          )}
                        </TableCell>
                        <TableCell className="max-w-[320px] text-xs text-slate-400">{detailLine(entry) || "—"}</TableCell>
                      </TableRow>
                    );
                  })}
                </TableBody>
              </Table>
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
