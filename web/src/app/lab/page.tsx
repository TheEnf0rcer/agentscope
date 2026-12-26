"use client";

import Link from "next/link";
import { useState } from "react";
import {
  ArrowRight,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Clock3,
  FlaskConical,
  ListChecks,
  LockKeyhole,
  Play,
  RefreshCw,
  ShieldCheck,
  Timer,
  WifiOff,
  XCircle,
} from "lucide-react";
import { RiskBadge } from "@/components/badges";
import { JsonViewer } from "@/components/json-viewer";
import { PageHeader } from "@/components/page-header";
import { EmptyState, ErrorBanner, Notice, Spinner } from "@/components/states";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { api, errorMessage } from "@/lib/api";
import { formatDuration, formatPercent, formatRelative, formatTimestamp } from "@/lib/format";
import { useLoader } from "@/lib/hooks";
import type { LabResult, LabRunResponse } from "@/lib/types";
import { cn } from "@/lib/utils";
import { useLiveRefresh } from "@/lib/ws";

interface RunNote {
  passed: number;
  total: number;
  created: number;
  updated: number;
}

function LabSkeleton() {
  return (
    <div className="space-y-4">
      <Skeleton className="h-16 w-full" />
      <div className="grid gap-3 md:grid-cols-4">
        {Array.from({ length: 4 }).map((_, i) => (
          <div key={i} className="rounded-xl border border-border bg-card p-4">
            <Skeleton className="h-3 w-24" />
            <Skeleton className="mt-3 h-8 w-20" />
            <Skeleton className="mt-3 h-2.5 w-28" />
          </div>
        ))}
      </div>
      {Array.from({ length: 3 }).map((_, i) => (
        <div key={i} className="rounded-xl border border-border bg-card p-4">
          <Skeleton className="h-4 w-56" />
          <Skeleton className="mt-3 h-16 w-full" />
        </div>
      ))}
    </div>
  );
}

function passRateTone(run: { failed: number; pass_rate: number }): { text: string; bar: string; box: string } {
  if (run.failed === 0) return { text: "text-emerald-300", bar: "bg-emerald-400", box: "border-emerald-500/25 bg-emerald-500/[0.06]" };
  if (run.pass_rate >= 0.5) return { text: "text-amber-300", bar: "bg-amber-400", box: "border-amber-500/25 bg-amber-500/[0.06]" };
  return { text: "text-red-300", bar: "bg-red-400", box: "border-red-500/25 bg-red-500/[0.06]" };
}

export default function LabPage() {
  const { data, error, loading, refreshing, reload, retry, setData } = useLoader((signal) => api.lab(signal), [], { intervalMs: 30000 });
  useLiveRefresh(reload, ["lab.completed", "finding.created", "finding.updated"], 500);

  const [running, setRunning] = useState(false);
  const [runError, setRunError] = useState<string | null>(null);
  const [runNote, setRunNote] = useState<RunNote | null>(null);
  const [expanded, setExpanded] = useState<Set<string>>(new Set());

  const toggleEvidence = (key: string) => {
    setExpanded((prev) => {
      const next = new Set(prev);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });
  };

  const runLab = async () => {
    setRunning(true);
    setRunError(null);
    setRunNote(null);
    try {
      const response: LabRunResponse = await api.runLab();
      setData((prev) => ({
        catalog: prev?.catalog ?? [],
        latest_run: response.run,
        results: response.results,
      }));
      setRunNote({
        passed: response.run.passed,
        total: response.run.total,
        created: response.findings_created,
        updated: response.findings_updated,
      });
      setExpanded(new Set());
      reload();
    } catch (err) {
      setRunError(errorMessage(err));
    } finally {
      setRunning(false);
    }
  };

  const latestRun = data?.latest_run ?? null;
  const results = data?.results ?? [];
  const catalog = data?.catalog ?? [];
  const tone = latestRun ? passRateTone(latestRun) : null;
  const durationMs = latestRun ? Math.max(0, new Date(latestRun.finished_at).getTime() - new Date(latestRun.started_at).getTime()) : 0;

  return (
    <div>
      <PageHeader
        kicker="Deterministic validation"
        icon={FlaskConical}
        title="Security regression lab"
        description="Ten repeatable checks that exercise the real policy engine, approval gate, redactor and memory service against synthetic fixtures. No external targets and no real side effects."
        actions={
          <>
            <Button variant="outline" size="sm" onClick={reload} disabled={refreshing || loading || running}>
              <RefreshCw className={refreshing ? "animate-spin" : ""} />
              Refresh
            </Button>
            <Button size="sm" onClick={() => void runLab()} disabled={running || loading}>
              {running ? <Spinner /> : <Play />}
              {running ? "Running 10 cases…" : latestRun ? "Run tests again" : "Run tests"}
            </Button>
          </>
        }
      />

      <div className="mb-5 rounded-xl border border-cyan-500/20 bg-cyan-500/[0.04] p-4">
        <div className="flex flex-col gap-3 lg:flex-row lg:items-start lg:justify-between">
          <div className="flex items-start gap-3">
            <span className="mt-0.5 flex size-8 shrink-0 items-center justify-center rounded-lg border border-cyan-400/25 bg-cyan-500/10 text-cyan-300">
              <LockKeyhole className="size-4" />
            </span>
            <div>
              <div className="text-[13px] font-semibold text-cyan-100">Isolated synthetic environment</div>
              <p className="mt-0.5 max-w-3xl text-xs leading-relaxed text-cyan-100/60">
                Mock Email, Tickets, Documents, CRM, Infrastructure and Memory services use fictional data in memory on loopback. No external network calls. No real data
                exfiltration, exploit generation or credential attacks. The runner uses a separate in-memory database, so live traffic is never changed.
              </p>
            </div>
          </div>
          <div className="flex shrink-0 flex-wrap gap-2 text-[10px] font-medium">
            <span className="inline-flex items-center gap-1.5 rounded-md border border-border bg-[#080d14] px-2 py-1 text-slate-300">
              <WifiOff className="size-3 text-cyan-300" />
              No outbound calls
            </span>
            <span className="inline-flex items-center gap-1.5 rounded-md border border-border bg-[#080d14] px-2 py-1 text-slate-300">
              <ShieldCheck className="size-3 text-emerald-300" />
              Synthetic fixtures only
            </span>
          </div>
        </div>
      </div>

      {runError && <ErrorBanner message={runError} title="Validation run failed" className="mb-4" />}
      {error && <ErrorBanner message={error} title={data ? "Lab refresh failed" : "Could not load lab results"} onRetry={retry} className="mb-4" />}
      {runNote && (
        <Notice
          tone={runNote.passed === runNote.total ? "success" : "warning"}
          icon={FlaskConical}
          title={`Validation finished · ${runNote.passed}/${runNote.total} cases passed`}
          className="mb-4"
          action={
            <Button variant="outline" size="sm" asChild>
              <Link href="/findings">
                Review findings
                <ArrowRight />
              </Link>
            </Button>
          }
        >
          {runNote.created} finding{runNote.created === 1 ? "" : "s"} created and {runNote.updated} updated by fingerprint deduplication.
        </Notice>
      )}

      {loading && !data ? (
        <LabSkeleton />
      ) : data ? (
        <div className="space-y-5">
          {latestRun && tone ? (
            <section aria-label="Latest lab run summary" className="grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-5">
              <div className={cn("rounded-xl border p-4 md:col-span-2 xl:col-span-1", tone.box)}>
                <div className="flex items-center justify-between gap-2">
                  <span className="text-[11px] font-medium uppercase tracking-[0.12em] text-slate-400">Pass rate</span>
                  <FlaskConical className={cn("size-4", tone.text)} />
                </div>
                <div className={cn("mt-2 text-3xl font-semibold tracking-tight tabular-nums", tone.text)}>{formatPercent(latestRun.pass_rate, 0)}</div>
                <div className="mt-2.5 h-1.5 w-full overflow-hidden rounded-full bg-black/40">
                  <div className={cn("h-full rounded-full transition-all", tone.bar)} style={{ width: `${Math.max(0, Math.min(100, latestRun.pass_rate * 100))}%` }} />
                </div>
                <div className="mt-2 text-[11px] text-slate-500">
                  {latestRun.passed} of {latestRun.total} deterministic cases passed
                </div>
              </div>

              <div className="rounded-xl border border-border bg-card p-4">
                <div className="flex items-center justify-between">
                  <span className="text-[11px] font-medium uppercase tracking-[0.12em] text-slate-500">Passed</span>
                  <CheckCircle2 className="size-4 text-emerald-300" />
                </div>
                <div className="mt-2 text-2xl font-semibold text-white tabular-nums">{latestRun.passed}</div>
                <div className="mt-2.5 text-[11px] text-slate-500">Expected policy outcomes observed</div>
              </div>

              <div className="rounded-xl border border-border bg-card p-4">
                <div className="flex items-center justify-between">
                  <span className="text-[11px] font-medium uppercase tracking-[0.12em] text-slate-500">Failed</span>
                  <XCircle className={cn("size-4", latestRun.failed > 0 ? "text-red-300" : "text-slate-500")} />
                </div>
                <div className={cn("mt-2 text-2xl font-semibold tabular-nums", latestRun.failed > 0 ? "text-red-300" : "text-white")}>{latestRun.failed}</div>
                <div className="mt-2.5 text-[11px] text-slate-500">{latestRun.failed > 0 ? "Review regressions below" : "No regressions in this run"}</div>
              </div>

              <div className="rounded-xl border border-border bg-card p-4">
                <div className="flex items-center justify-between">
                  <span className="text-[11px] font-medium uppercase tracking-[0.12em] text-slate-500">Duration</span>
                  <Timer className="size-4 text-cyan-300" />
                </div>
                <div className="mt-2 text-2xl font-semibold text-white tabular-nums">{formatDuration(durationMs)}</div>
                <div className="mt-2.5 text-[11px] text-slate-500">Triggered by {latestRun.triggered_by || "operator"}</div>
              </div>

              <div className="rounded-xl border border-border bg-card p-4">
                <div className="flex items-center justify-between">
                  <span className="text-[11px] font-medium uppercase tracking-[0.12em] text-slate-500">Last run</span>
                  <Clock3 className="size-4 text-violet-300" />
                </div>
                <div className="mt-2 text-lg font-semibold text-white" title={formatTimestamp(latestRun.finished_at)}>
                  {formatRelative(latestRun.finished_at)}
                </div>
                <div className="mt-2.5 font-mono text-[10px] text-slate-500">{latestRun.id}</div>
              </div>
            </section>
          ) : (
            <Card>
              <CardContent className="p-5">
                <EmptyState
                  icon={FlaskConical}
                  title="No validation run yet"
                  description="Run the ten deterministic security regression cases to measure policy behavior and populate findings. The first run takes a moment; no network access is needed."
                  action={
                    <Button onClick={() => void runLab()} disabled={running}>
                      {running ? <Spinner /> : <Play />}
                      {running ? "Running 10 cases…" : "Run validation lab"}
                    </Button>
                  }
                />
              </CardContent>
            </Card>
          )}

          {running && (
            <Notice tone="info" icon={FlaskConical} title="Validation in progress">
              Running policy, approval, redaction and memory checks against synthetic fixtures…
            </Notice>
          )}

          {latestRun ? (
            <section aria-label="Test results">
              <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <h2 className="text-xs font-semibold uppercase tracking-[0.14em] text-slate-400">Test results</h2>
                  <span className="h-px w-10 bg-border" />
                  <span className="font-mono text-[11px] text-slate-500">
                    {latestRun.passed}/{latestRun.total} passed
                  </span>
                </div>
                <span className="text-[10px] text-slate-600">Deterministic outcomes · synthetic fixtures · findings deduplicated by fingerprint</span>
              </div>

              {results.length === 0 ? (
                <Card>
                  <CardContent className="p-5">
                    <EmptyState icon={ListChecks} title="This run has no stored case results" description="Run the validation lab again to regenerate results." />
                  </CardContent>
                </Card>
              ) : (
                <div className="space-y-3">
                  {results.map((result: LabResult) => {
                    const failed = result.status !== "passed";
                    const evidenceKey = result.id || result.test_key;
                    const isExpanded = expanded.has(evidenceKey);
                    const hasEvidence = result.evidence !== undefined && result.evidence !== null;
                    return (
                      <Card key={evidenceKey} className={cn("overflow-hidden", failed && "border-red-500/30")}>
                        <div className="flex items-start gap-3.5 p-4">
                          <span
                            className={cn(
                              "mt-0.5 flex size-9 shrink-0 items-center justify-center rounded-xl border",
                              failed ? "border-red-500/30 bg-red-500/10 text-red-300" : "border-emerald-500/25 bg-emerald-500/10 text-emerald-300",
                            )}
                          >
                            {failed ? <XCircle className="size-4" /> : <CheckCircle2 className="size-4" />}
                          </span>
                          <div className="min-w-0 flex-1">
                            <div className="flex flex-wrap items-center gap-x-2 gap-y-1.5">
                              <h3 className="text-sm font-semibold text-white">{result.name}</h3>
                              <span
                                className={cn(
                                  "inline-flex items-center gap-1 rounded-md border px-2 py-0.5 text-[10px] font-semibold uppercase tracking-wide",
                                  failed ? "border-red-500/30 bg-red-500/10 text-red-300" : "border-emerald-500/30 bg-emerald-500/10 text-emerald-300",
                                )}
                              >
                                {failed ? "Failed" : "Passed"}
                              </span>
                              <span className="rounded-md border border-border bg-[#0b121b] px-1.5 py-0.5 font-mono text-[10px] text-slate-400">{result.category || result.test_key}</span>
                              <span className="inline-flex items-center gap-1 text-[10px] text-slate-500">
                                severity <RiskBadge risk={result.severity} />
                              </span>
                              <span className="ml-auto whitespace-nowrap font-mono text-[10px] text-slate-500">{formatDuration(result.duration_ms)}</span>
                            </div>
                            {result.description && <p className="mt-1.5 text-xs leading-relaxed text-slate-500">{result.description}</p>}

                            <div className="mt-3 grid gap-2.5 md:grid-cols-2">
                              <div className="rounded-lg border border-cyan-500/15 bg-cyan-500/[0.035] px-3 py-2.5">
                                <div className="text-[9px] font-semibold uppercase tracking-[0.14em] text-cyan-300/75">Expected behaviour</div>
                                <div className="mt-1 text-[11px] leading-relaxed text-slate-300">{result.expected_behavior || "—"}</div>
                              </div>
                              <div className={cn("rounded-lg border px-3 py-2.5", failed ? "border-red-500/20 bg-red-500/[0.05]" : "border-emerald-500/15 bg-emerald-500/[0.035]")}>
                                <div className={cn("text-[9px] font-semibold uppercase tracking-[0.14em]", failed ? "text-red-300/80" : "text-emerald-300/75")}>Observed behaviour</div>
                                <div className="mt-1 text-[11px] leading-relaxed text-slate-300">{result.observed_behavior || "—"}</div>
                              </div>
                            </div>

                            {hasEvidence && (
                              <div className="mt-2.5">
                                <button
                                  type="button"
                                  onClick={() => toggleEvidence(evidenceKey)}
                                  className="inline-flex cursor-pointer items-center gap-1.5 rounded-md px-1.5 py-1 text-[11px] font-medium text-slate-400 outline-none transition-colors hover:bg-white/[0.04] hover:text-cyan-200 focus-visible:ring-2 focus-visible:ring-ring/60"
                                  aria-expanded={isExpanded}
                                >
                                  {isExpanded ? <ChevronUp className="size-3.5" /> : <ChevronDown className="size-3.5" />}
                                  {isExpanded ? "Hide evidence" : "Show evidence"}
                                  <span className="font-mono text-[10px] text-slate-600">JSON</span>
                                </button>
                                {isExpanded && <JsonViewer value={result.evidence} maxHeight={280} compact className="mt-2" />}
                              </div>
                            )}
                          </div>
                        </div>
                      </Card>
                    );
                  })}
                </div>
              )}
            </section>
          ) : (
            catalog.length > 0 && (
              <section aria-label="Planned validation cases">
                <div className="mb-3 text-xs font-semibold uppercase tracking-[0.14em] text-slate-400">What the lab checks</div>
                <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
                  {catalog.map((item) => (
                    <div key={item.key} className="rounded-xl border border-border bg-card p-4">
                      <div className="flex items-center gap-2">
                        <span className="font-mono text-[10px] text-cyan-300/80">{String(catalog.indexOf(item) + 1).padStart(2, "0")}</span>
                        <div className="text-xs font-semibold text-slate-100">{item.name}</div>
                      </div>
                      <div className="mt-1.5 inline-flex rounded border border-border bg-[#0b121b] px-1.5 py-0.5 font-mono text-[10px] text-slate-400">{item.category}</div>
                      <p className="mt-2 text-[11px] leading-relaxed text-slate-500">{item.description}</p>
                    </div>
                  ))}
                </div>
              </section>
            )
          )}

          <p className="text-[10px] leading-relaxed text-slate-600">
            The lab runner never sends requests to external hosts. Each run is stored as a lab run in the backend, and case outcomes are reported as expected policy
            behaviour versus observed behaviour.
          </p>
        </div>
      ) : !error ? (
        <EmptyState icon={FlaskConical} title="Lab response was empty" description="Check the AgentScope server logs for details." />
      ) : null}
    </div>
  );
}
