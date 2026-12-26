import type { LucideIcon } from "lucide-react";
import type { ReactNode } from "react";
import { cn } from "@/lib/utils";

type Tone = "cyan" | "emerald" | "amber" | "red" | "violet" | "slate" | "orange";

const TONES: Record<Tone, { icon: string; glow: string; line: string }> = {
  cyan: {
    icon: "border-cyan-400/20 bg-cyan-500/10 text-cyan-300",
    glow: "group-hover:shadow-[0_0_50px_-24px_rgba(34,211,238,0.55)]",
    line: "from-cyan-400/70 via-cyan-400/20",
  },
  emerald: {
    icon: "border-emerald-400/20 bg-emerald-500/10 text-emerald-300",
    glow: "group-hover:shadow-[0_0_50px_-24px_rgba(52,211,153,0.5)]",
    line: "from-emerald-400/70 via-emerald-400/20",
  },
  amber: {
    icon: "border-amber-400/20 bg-amber-500/10 text-amber-300",
    glow: "group-hover:shadow-[0_0_50px_-24px_rgba(251,191,36,0.45)]",
    line: "from-amber-400/70 via-amber-400/20",
  },
  orange: {
    icon: "border-orange-400/20 bg-orange-500/10 text-orange-300",
    glow: "group-hover:shadow-[0_0_50px_-24px_rgba(251,146,60,0.45)]",
    line: "from-orange-400/70 via-orange-400/20",
  },
  red: {
    icon: "border-red-400/20 bg-red-500/10 text-red-300",
    glow: "group-hover:shadow-[0_0_50px_-24px_rgba(248,113,113,0.45)]",
    line: "from-red-400/70 via-red-400/20",
  },
  violet: {
    icon: "border-violet-400/20 bg-violet-500/10 text-violet-300",
    glow: "group-hover:shadow-[0_0_50px_-24px_rgba(167,139,250,0.45)]",
    line: "from-violet-400/70 via-violet-400/20",
  },
  slate: {
    icon: "border-slate-500/25 bg-slate-500/10 text-slate-300",
    glow: "",
    line: "from-slate-400/50 via-slate-400/10",
  },
};

interface MetricCardProps {
  label: string;
  value: ReactNode;
  hint?: ReactNode;
  icon: LucideIcon;
  tone?: Tone;
  className?: string;
}

export function MetricCard({ label, value, hint, icon: Icon, tone = "cyan", className }: MetricCardProps) {
  const t = TONES[tone];
  return (
    <div
      className={cn(
        "group panel-shine relative overflow-hidden rounded-xl border border-border bg-card p-4 transition-all duration-300 hover:border-[#2a3a4e]",
        t.glow,
        className,
      )}
    >
      <div className="flex items-start justify-between gap-3">
        <div className="min-w-0">
          <div className="text-[11px] font-medium uppercase tracking-[0.12em] text-slate-500">{label}</div>
          <div className="mt-2 text-2xl font-semibold tracking-tight text-white tabular-nums">{value}</div>
        </div>
        <span className={cn("flex size-8 shrink-0 items-center justify-center rounded-lg border", t.icon)}>
          <Icon className="size-4" />
        </span>
      </div>
      {hint && <div className="mt-2.5 text-[11px] leading-relaxed text-slate-500">{hint}</div>}
      <div className={cn("absolute inset-x-4 bottom-0 h-px bg-gradient-to-r to-transparent opacity-70", t.line)} />
    </div>
  );
}
