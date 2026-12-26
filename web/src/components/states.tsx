"use client";

import type { ReactNode } from "react";
import { AlertCircle, AlertTriangle, Info, Loader2, RefreshCw, ShieldAlert, type LucideIcon } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import { cn } from "@/lib/utils";

export function Spinner({ className }: { className?: string }) {
  return <Loader2 className={cn("size-4 animate-spin", className)} aria-hidden="true" />;
}

export function ErrorBanner({
  message,
  title = "Could not load data",
  onRetry,
  className,
}: {
  message: string;
  title?: string;
  onRetry?: () => void;
  className?: string;
}) {
  return (
    <div
      role="alert"
      className={cn(
        "flex flex-col gap-3 rounded-xl border border-red-500/25 bg-red-500/[0.07] px-4 py-3.5 text-sm sm:flex-row sm:items-center sm:justify-between",
        className,
      )}
    >
      <div className="flex items-start gap-3">
        <AlertCircle className="mt-0.5 size-4 shrink-0 text-red-400" />
        <div>
          <div className="font-medium text-red-200">{title}</div>
          <div className="mt-0.5 text-xs leading-relaxed text-red-200/70">{message}</div>
        </div>
      </div>
      {onRetry && (
        <Button variant="outline" size="sm" onClick={onRetry} className="shrink-0 border-red-500/25 text-red-200 hover:bg-red-500/10">
          <RefreshCw className="size-3.5" />
          Retry
        </Button>
      )}
    </div>
  );
}

export function Notice({
  tone = "info",
  title,
  children,
  icon,
  action,
  className,
}: {
  tone?: "info" | "warning" | "success" | "danger" | "violet";
  title?: string;
  children?: ReactNode;
  icon?: LucideIcon;
  action?: ReactNode;
  className?: string;
}) {
  const toneMap = {
    info: {
      box: "border-cyan-500/20 bg-cyan-500/[0.055]",
      iconBox: "border-cyan-400/25 bg-cyan-500/10 text-cyan-300",
      title: "text-cyan-100",
      body: "text-cyan-100/65",
      Fallback: Info,
    },
    warning: {
      box: "border-amber-500/20 bg-amber-500/[0.055]",
      iconBox: "border-amber-400/25 bg-amber-500/10 text-amber-300",
      title: "text-amber-100",
      body: "text-amber-100/65",
      Fallback: AlertTriangle,
    },
    success: {
      box: "border-emerald-500/20 bg-emerald-500/[0.055]",
      iconBox: "border-emerald-400/25 bg-emerald-500/10 text-emerald-300",
      title: "text-emerald-100",
      body: "text-emerald-100/65",
      Fallback: ShieldAlert,
    },
    danger: {
      box: "border-red-500/25 bg-red-500/[0.06]",
      iconBox: "border-red-400/25 bg-red-500/10 text-red-300",
      title: "text-red-100",
      body: "text-red-100/65",
      Fallback: AlertCircle,
    },
    violet: {
      box: "border-violet-500/20 bg-violet-500/[0.055]",
      iconBox: "border-violet-400/25 bg-violet-500/10 text-violet-300",
      title: "text-violet-100",
      body: "text-violet-100/65",
      Fallback: Info,
    },
  } as const;
  const t = toneMap[tone];
  const Icon = icon ?? t.Fallback;
  return (
    <div className={cn("flex items-start gap-3 rounded-xl border px-4 py-3.5", t.box, className)}>
      <span className={cn("mt-0.5 flex size-7 shrink-0 items-center justify-center rounded-lg border", t.iconBox)}>
        <Icon className="size-3.5" />
      </span>
      <div className="min-w-0 flex-1 text-xs leading-relaxed">
        {title && <div className={cn("text-[13px] font-semibold", t.title)}>{title}</div>}
        {children && <div className={cn(title && "mt-0.5", t.body)}>{children}</div>}
      </div>
      {action && <div className="shrink-0">{action}</div>}
    </div>
  );
}

export function EmptyState({
  icon: Icon,
  title,
  description,
  action,
  className,
}: {
  icon?: LucideIcon;
  title: string;
  description?: ReactNode;
  action?: ReactNode;
  className?: string;
}) {
  return (
    <div className={cn("flex flex-col items-center justify-center rounded-xl border border-dashed border-[#223043] bg-[#080d14]/50 px-6 py-12 text-center", className)}>
      {Icon && (
        <span className="mb-3 flex size-11 items-center justify-center rounded-xl border border-border bg-[#0c131c] text-slate-500">
          <Icon className="size-5" />
        </span>
      )}
      <div className="text-sm font-medium text-slate-200">{title}</div>
      {description && <div className="mt-1.5 max-w-md text-xs leading-relaxed text-slate-500">{description}</div>}
      {action && <div className="mt-4">{action}</div>}
    </div>
  );
}

export function CardSkeletons({ count = 4, className }: { count?: number; className?: string }) {
  return (
    <div className={cn("grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4", className)}>
      {Array.from({ length: count }).map((_, i) => (
        <div key={i} className="rounded-xl border border-border bg-card p-5">
          <Skeleton className="h-3 w-24" />
          <Skeleton className="mt-3 h-8 w-20" />
          <Skeleton className="mt-3 h-2.5 w-32" />
        </div>
      ))}
    </div>
  );
}

export function TableSkeleton({ rows = 6 }: { rows?: number }) {
  return (
    <div className="rounded-xl border border-border bg-card p-5">
      <div className="flex items-center justify-between">
        <Skeleton className="h-8 w-56" />
        <Skeleton className="h-8 w-40" />
      </div>
      <div className="mt-5 space-y-3">
        {Array.from({ length: rows }).map((_, i) => (
          <Skeleton key={i} className="h-10 w-full" />
        ))}
      </div>
    </div>
  );
}
