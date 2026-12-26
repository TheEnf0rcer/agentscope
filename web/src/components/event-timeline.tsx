"use client";

import { OriginBadge } from "@/components/provenance-badges";
import { riskTone } from "@/lib/format";
import { cn } from "@/lib/utils";
import type { ExecutionEvent } from "@/lib/types";
import { eventMeta } from "./event-meta";

interface EventTimelineProps {
  events: ExecutionEvent[];
  startTime?: string;
  selectedId?: string | null;
  onSelect?: (event: ExecutionEvent) => void;
  dense?: boolean;
  className?: string;
  emptyLabel?: string;
}

function formatOffset(timestamp: string, start?: string): string {
  if (!start) return "";
  const delta = new Date(timestamp).getTime() - new Date(start).getTime();
  if (Number.isNaN(delta)) return "";
  const sign = delta < 0 ? "−" : "+";
  const abs = Math.abs(delta);
  if (abs < 1000) return `${sign}${Math.round(abs)} ms`;
  return `${sign}${(abs / 1000).toFixed(2)} s`;
}

export function EventTimeline({
  events,
  startTime,
  selectedId,
  onSelect,
  dense = false,
  className,
  emptyLabel = "No execution events recorded.",
}: EventTimelineProps) {
  if (!events || events.length === 0) {
    return <div className={cn("rounded-lg border border-dashed border-border px-4 py-8 text-center text-xs text-slate-500", className)}>{emptyLabel}</div>;
  }

  return (
    <div className={cn("relative", className)}>
      <div className="absolute bottom-3 left-[15px] top-3 w-px bg-gradient-to-b from-cyan-500/30 via-border to-transparent" aria-hidden="true" />
      <ol className="relative space-y-2">
        {events.map((event) => {
          const meta = eventMeta(event.type);
          const Icon = meta.icon;
          const selected = selectedId === event.span_id;
          const content = (
            <>
              <span
                className="relative z-10 mt-0.5 flex size-8 shrink-0 items-center justify-center rounded-lg border"
                style={{ borderColor: `${meta.color}55`, backgroundColor: meta.bg, color: meta.color }}
              >
                <Icon className="size-3.5" />
              </span>
              <span className="min-w-0 flex-1">
                <span className="flex flex-wrap items-center gap-x-2 gap-y-1">
                  <span className="truncate text-[12px] font-semibold text-slate-100">{event.title || meta.label}</span>
                  {event.status && event.status !== "ok" && (
                    <span
                      className={cn(
                        "rounded border px-1.5 py-0.5 text-[9px] font-semibold uppercase tracking-wide",
                        event.status === "blocked" || event.status === "error"
                          ? "border-red-500/30 bg-red-500/10 text-red-300"
                          : event.status === "pending"
                            ? "border-violet-500/30 bg-violet-500/10 text-violet-200"
                            : "border-slate-600/40 bg-slate-800/50 text-slate-300",
                      )}
                    >
                      {event.status}
                    </span>
                  )}
                  {event.risk && ["high", "critical"].includes(event.risk) && (
                    <span className={cn("rounded border px-1.5 py-0.5 text-[9px] font-semibold uppercase tracking-wide", riskTone(event.risk))}>
                      {event.risk}
                    </span>
                  )}
                  <OriginBadge origin={event.origin} />
                </span>
                {!dense && event.summary && <span className="mt-0.5 line-clamp-2 block text-[11px] leading-relaxed text-slate-500">{event.summary}</span>}
                <span className="mt-1 flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[10px] text-slate-500">
                  <span style={{ color: `${meta.color}cc` }}>{meta.label}</span>
                  {startTime && <span className="font-mono text-slate-600">{formatOffset(event.timestamp, startTime)}</span>}
                  {event.duration_ms > 0 && <span className="font-mono text-slate-600">{event.duration_ms} ms</span>}
                </span>
              </span>
            </>
          );

          if (onSelect) {
            return (
              <li key={event.id || event.span_id}>
                <button
                  type="button"
                  onClick={() => onSelect(event)}
                  className={cn(
                    "flex w-full cursor-pointer items-start gap-3 rounded-lg border px-2 py-2 text-left outline-none transition-all focus-visible:ring-2 focus-visible:ring-ring/60",
                    selected
                      ? "border-cyan-400/30 bg-cyan-500/[0.07]"
                      : "border-transparent hover:border-border hover:bg-white/[0.025]",
                  )}
                >
                  {content}
                </button>
              </li>
            );
          }

          return (
            <li key={event.id || event.span_id} className="flex items-start gap-3 rounded-lg px-2 py-2">
              {content}
            </li>
          );
        })}
      </ol>
    </div>
  );
}
