"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import {
  Activity,
  Bot,
  Boxes,
  Bug,
  FlaskConical,
  LayoutDashboard,
  LayoutGrid,
  LockKeyhole,
  LogOut,
  Network,
  ScrollText,
  ShieldCheck,
  UserRound,
  Workflow,
  type LucideIcon,
} from "lucide-react";
import type { ReactNode } from "react";
import { LoginScreen } from "@/components/login-screen";
import { Spinner } from "@/components/states";
import { AuthProvider, useAuth } from "@/lib/auth";
import { cn } from "@/lib/utils";
import { LiveProvider, useLiveStatus } from "@/lib/ws";

interface NavItem {
  href: string;
  label: string;
  icon: LucideIcon;
}

interface NavGroup {
  label: string;
  items: NavItem[];
}

const NAV_GROUPS: NavGroup[] = [
  {
    label: "Monitor",
    items: [
      { href: "/", label: "Dashboard", icon: LayoutDashboard },
      { href: "/traffic", label: "Traffic", icon: Activity },
      { href: "/inventory", label: "Inventory", icon: Boxes },
      { href: "/graph", label: "Execution Graph", icon: Workflow },
      { href: "/provenance", label: "Data Flow", icon: Network },
    ],
  },
  {
    label: "Agents",
    items: [
      { href: "/agents", label: "Agent overview", icon: Bot },
      { href: "/agents/matrix", label: "Permission matrix", icon: LayoutGrid },
    ],
  },
  {
    label: "Control",
    items: [
      { href: "/policies", label: "Policies", icon: ShieldCheck },
      { href: "/lab", label: "Validation Lab", icon: FlaskConical },
      { href: "/findings", label: "Findings", icon: Bug },
      { href: "/audit", label: "Audit log", icon: ScrollText },
    ],
  },
];

function normalizePath(pathname: string | null): string {
  if (!pathname) return "/";
  const trimmed = pathname.replace(/\/+$/, "");
  return trimmed || "/";
}

function isActive(pathname: string, href: string): boolean {
  if (href === "/") return pathname === "/";
  // The agent overview owns /agents and /agents/detail; the matrix page is separate.
  if (href === "/agents") return pathname === "/agents" || pathname.startsWith("/agents/detail");
  return pathname === href || pathname.startsWith(`${href}/`);
}

function BrandMark() {
  return (
    <Link href="/" className="group flex items-center gap-3 outline-none focus-visible:ring-2 focus-visible:ring-ring/60 rounded-xl">
      <span className="relative flex size-10 shrink-0 items-center justify-center rounded-xl border border-cyan-400/25 bg-gradient-to-br from-cyan-400/20 via-cyan-500/5 to-emerald-500/15 shadow-[0_0_30px_-10px_rgba(34,211,238,0.65)]">
        <ShieldCheck className="size-5 text-cyan-300 transition-transform group-hover:scale-105" />
        <span className="absolute -right-0.5 -top-0.5 size-2 rounded-full bg-emerald-400 ring-2 ring-[#070b11]" />
      </span>
      <span className="min-w-0">
        <span className="block text-[15px] font-semibold tracking-tight text-white">AgentScope</span>
        <span className="block text-[10px] font-semibold uppercase tracking-[0.2em] text-slate-500">Security workbench</span>
      </span>
    </Link>
  );
}

function LiveStatus({ compact = false }: { compact?: boolean }) {
  const status = useLiveStatus();
  const label = status === "connected" ? "Live" : status === "connecting" ? "Connecting" : "Reconnecting";
  const dot =
    status === "connected"
      ? "bg-emerald-400 shadow-[0_0_8px_rgba(52,211,153,0.9)]"
      : status === "connecting"
        ? "bg-amber-400 animate-pulse"
        : "bg-red-400 animate-pulse";
  const text = status === "connected" ? "text-emerald-300" : status === "connecting" ? "text-amber-300" : "text-red-300";

  if (compact) {
    return (
      <span className="inline-flex items-center gap-1.5 rounded-full border border-border bg-[#0b1119] px-2.5 py-1 text-[11px] font-medium">
        <span className={cn("size-1.5 rounded-full", dot)} />
        <span className={text}>{label}</span>
      </span>
    );
  }

  return (
    <div className="flex items-center justify-between rounded-lg border border-border bg-[#080d14] px-3 py-2">
      <span className="flex items-center gap-2 text-xs text-slate-400">
        <span className={cn("size-1.5 rounded-full", dot)} />
        Live stream
      </span>
      <span className={cn("text-[11px] font-semibold uppercase tracking-wider", text)}>{label}</span>
    </div>
  );
}

function Sidebar({ pathname }: { pathname: string }) {
  const { operator, logout } = useAuth();
  return (
    <aside className="fixed inset-y-0 left-0 z-40 hidden w-64 flex-col border-r border-border bg-[#070b11]/95 backdrop-blur-xl lg:flex">
      <div className="flex h-16 shrink-0 items-center border-b border-border/80 px-5">
        <BrandMark />
      </div>

      <nav className="scrollbar-thin flex-1 overflow-y-auto px-3 py-5" aria-label="Main navigation">
        <div className="space-y-7">
          {NAV_GROUPS.map((group) => (
            <div key={group.label}>
              <div className="mb-2 px-3 text-[10px] font-semibold uppercase tracking-[0.2em] text-slate-600">{group.label}</div>
              <ul className="space-y-1">
                {group.items.map((item) => {
                  const active = isActive(pathname, item.href);
                  const Icon = item.icon;
                  return (
                    <li key={item.href}>
                      <Link
                        href={item.href}
                        aria-current={active ? "page" : undefined}
                        className={cn(
                          "group relative flex items-center gap-3 rounded-lg border px-3 py-2 text-[13px] font-medium outline-none transition-all focus-visible:ring-2 focus-visible:ring-ring/60",
                          active
                            ? "border-cyan-400/20 bg-gradient-to-r from-cyan-500/15 via-cyan-500/5 to-transparent text-white shadow-[inset_0_1px_0_rgba(255,255,255,0.04)]"
                            : "border-transparent text-slate-400 hover:bg-white/[0.035] hover:text-slate-100",
                        )}
                      >
                        {active && <span className="absolute inset-y-2 left-0 w-0.5 rounded-full bg-cyan-300 shadow-[0_0_10px_rgba(34,211,238,0.9)]" />}
                        <Icon className={cn("size-4 shrink-0 transition-colors", active ? "text-cyan-300" : "text-slate-500 group-hover:text-slate-300")} />
                        <span>{item.label}</span>
                      </Link>
                    </li>
                  );
                })}
              </ul>
            </div>
          ))}
        </div>
      </nav>

      <div className="shrink-0 space-y-3 border-t border-border/80 p-4">
        <LiveStatus />
        <div className="flex items-center justify-between gap-2 rounded-lg border border-border bg-[#080d14] px-3 py-2">
          <span className="flex min-w-0 items-center gap-2 text-xs text-slate-300" title={`Signed in as ${operator}`}>
            <UserRound className="size-3.5 shrink-0 text-cyan-300/80" />
            <span className="truncate">{operator}</span>
          </span>
          <button
            type="button"
            onClick={() => void logout()}
            aria-label="Sign out"
            className="inline-flex shrink-0 items-center gap-1 rounded-md px-1.5 py-1 text-[11px] font-medium text-slate-400 outline-none transition-colors hover:bg-white/[0.05] hover:text-slate-100 focus-visible:ring-2 focus-visible:ring-ring/60"
          >
            <LogOut className="size-3.5" />
            Sign out
          </button>
        </div>
        <div className="flex items-center justify-between px-1 text-[11px] text-slate-500">
          <span className="inline-flex items-center gap-1.5">
            <LockKeyhole className="size-3 text-emerald-400/80" />
            Local only
          </span>
          <span className="font-mono text-slate-600">v0.1.0</span>
        </div>
      </div>
    </aside>
  );
}

function MobileHeader({ pathname }: { pathname: string }) {
  const { logout } = useAuth();
  return (
    <header className="sticky top-0 z-50 border-b border-border bg-[#070b11]/92 backdrop-blur-xl lg:hidden">
      <div className="flex h-14 items-center justify-between gap-2 px-4">
        <BrandMark />
        <div className="flex items-center gap-2">
          <LiveStatus compact />
          <button
            type="button"
            onClick={() => void logout()}
            aria-label="Sign out"
            className="inline-flex size-8 items-center justify-center rounded-lg border border-border bg-[#0b1119] text-slate-400 outline-none transition-colors hover:text-slate-100 focus-visible:ring-2 focus-visible:ring-ring/60"
          >
            <LogOut className="size-3.5" />
          </button>
        </div>
      </div>
      <nav className="scrollbar-thin flex gap-1 overflow-x-auto border-t border-border/70 px-3 py-2" aria-label="Main navigation">
        {NAV_GROUPS.flatMap((group) => group.items).map((item) => {
          const active = isActive(pathname, item.href);
          const Icon = item.icon;
          return (
            <Link
              key={item.href}
              href={item.href}
              aria-current={active ? "page" : undefined}
              className={cn(
                "inline-flex shrink-0 items-center gap-1.5 rounded-lg border px-2.5 py-1.5 text-xs font-medium transition-colors",
                active
                  ? "border-cyan-400/25 bg-cyan-500/12 text-cyan-100"
                  : "border-transparent text-slate-400 hover:bg-white/[0.04] hover:text-slate-100",
              )}
            >
              <Icon className="size-3.5" />
              {item.label}
            </Link>
          );
        })}
      </nav>
    </header>
  );
}

function AuthenticatedShell({ children }: { children: ReactNode }) {
  const rawPathname = usePathname();
  const pathname = normalizePath(rawPathname);

  return (
    <LiveProvider>
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:fixed focus:left-4 focus:top-4 focus:z-[100] focus:rounded-lg focus:bg-cyan-400 focus:px-3 focus:py-2 focus:text-sm focus:font-medium focus:text-slate-950"
      >
        Skip to content
      </a>
      <div className="relative min-h-screen">
        <div className="app-backdrop pointer-events-none fixed inset-0 z-0" aria-hidden="true" />
        <Sidebar pathname={pathname} />
        <MobileHeader pathname={pathname} />
        <div className="relative z-10 lg:pl-64">
          <main id="main-content" className="mx-auto w-full max-w-[1560px] px-4 pb-16 pt-5 sm:px-6 lg:px-8 lg:pt-7">
            {children}
          </main>
        </div>
      </div>
    </LiveProvider>
  );
}

function AuthGate({ children }: { children: ReactNode }) {
  const { ready, authenticated } = useAuth();
  if (!ready) {
    return (
      <div className="relative flex min-h-screen items-center justify-center">
        <div className="app-backdrop pointer-events-none fixed inset-0 z-0" aria-hidden="true" />
        <div className="relative z-10 flex items-center gap-2 text-xs text-slate-400">
          <Spinner className="size-4 text-cyan-300" />
          Checking operator session…
        </div>
      </div>
    );
  }
  if (!authenticated) return <LoginScreen />;
  return <AuthenticatedShell>{children}</AuthenticatedShell>;
}

export function AppShell({ children }: { children: ReactNode }) {
  return (
    <AuthProvider>
      <AuthGate>{children}</AuthGate>
    </AuthProvider>
  );
}
