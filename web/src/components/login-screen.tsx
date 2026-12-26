"use client";

import { useState } from "react";
import type { FormEvent } from "react";
import { KeyRound, LogIn, ShieldCheck, UserRound } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Spinner } from "@/components/states";
import { errorMessage } from "@/lib/api";
import { useAuth } from "@/lib/auth";

export function LoginScreen() {
  const { login } = useAuth();
  const [token, setToken] = useState("");
  const [operator, setOperator] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    setError(null);
    if (!token.trim()) {
      setError("Enter the operator token.");
      return;
    }
    setBusy(true);
    try {
      await login(token, operator);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="relative flex min-h-screen items-center justify-center px-4 py-10">
      <div className="app-backdrop pointer-events-none fixed inset-0 z-0" aria-hidden="true" />
      <div className="relative z-10 w-full max-w-md">
        <div className="mb-6 flex items-center justify-center gap-3">
          <span className="relative flex size-11 shrink-0 items-center justify-center rounded-xl border border-cyan-400/25 bg-gradient-to-br from-cyan-400/20 via-cyan-500/5 to-emerald-500/15 shadow-[0_0_30px_-10px_rgba(34,211,238,0.65)]">
            <ShieldCheck className="size-5 text-cyan-300" />
          </span>
          <span className="text-left">
            <span className="block text-base font-semibold tracking-tight text-white">AgentScope</span>
            <span className="block text-[10px] font-semibold uppercase tracking-[0.2em] text-slate-500">Security workbench</span>
          </span>
        </div>
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <KeyRound className="size-4 text-cyan-300" />
              Operator sign-in
            </CardTitle>
            <CardDescription>This workbench is protected. Enter the operator token to open the dashboard and API.</CardDescription>
          </CardHeader>
          <CardContent>
            <form onSubmit={submit} className="space-y-4">
              {error && (
                <div role="alert" className="rounded-lg border border-red-500/25 bg-red-500/[0.07] px-3 py-2.5 text-xs leading-relaxed text-red-200">
                  {error}
                </div>
              )}
              <div className="space-y-1.5">
                <label htmlFor="operator-token" className="text-xs font-medium text-slate-300">
                  Operator token
                </label>
                <Input
                  id="operator-token"
                  name="token"
                  type="password"
                  autoComplete="current-password"
                  autoFocus
                  value={token}
                  onChange={(event) => setToken(event.target.value)}
                  placeholder="Paste your operator token"
                />
              </div>
              <div className="space-y-1.5">
                <label htmlFor="operator-name" className="text-xs font-medium text-slate-300">
                  Operator name (optional)
                </label>
                <div className="relative">
                  <UserRound className="pointer-events-none absolute left-3 top-1/2 size-3.5 -translate-y-1/2 text-slate-500" />
                  <Input
                    id="operator-name"
                    name="operator"
                    autoComplete="username"
                    className="pl-8"
                    value={operator}
                    onChange={(event) => setOperator(event.target.value)}
                    placeholder="operator"
                  />
                </div>
              </div>
              <Button type="submit" className="w-full" disabled={busy}>
                {busy ? <Spinner /> : <LogIn />}
                Sign in
              </Button>
            </form>
            <p className="mt-4 text-[11px] leading-relaxed text-slate-500">
              The token comes from <code className="font-mono text-slate-400">AGENTSCOPE_OPERATOR_TOKEN</code> or the token file (default:{" "}
              <code className="font-mono text-slate-400">data/operator.token</code>). The operator name is recorded in the audit log.
            </p>
          </CardContent>
        </Card>
        <p className="mt-4 text-center text-[11px] text-slate-500">
          Agent-facing MCP proxy and HTTP tool gateway endpoints stay available to your agents without sign-in.
        </p>
      </div>
    </div>
  );
}
