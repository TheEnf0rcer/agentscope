"use client";

import { createContext, useCallback, useContext, useEffect, useMemo, useState } from "react";
import type { ReactNode } from "react";
import { api } from "./api";

interface AuthState {
  ready: boolean;
  authenticated: boolean;
  authRequired: boolean;
  operator: string;
}

interface AuthContextValue extends AuthState {
  login: (token: string, operator: string) => Promise<void>;
  logout: () => Promise<void>;
}

const AuthContext = createContext<AuthContextValue>({
  ready: false,
  authenticated: false,
  authRequired: true,
  operator: "",
  login: async () => undefined,
  logout: async () => undefined,
});

export function AuthProvider({ children }: { children: ReactNode }) {
  const [state, setState] = useState<AuthState>({ ready: false, authenticated: false, authRequired: true, operator: "" });

  useEffect(() => {
    let disposed = false;
    (async () => {
      try {
        const res = await api.authStatus();
        if (disposed) return;
        setState({ ready: true, authenticated: res.authenticated, authRequired: res.auth_required, operator: res.operator || "operator" });
      } catch {
        if (disposed) return;
        // Backend unreachable: show the sign-in screen so the user can retry.
        setState({ ready: true, authenticated: false, authRequired: true, operator: "" });
      }
    })();
    return () => {
      disposed = true;
    };
  }, []);

  useEffect(() => {
    // Any 401 from an operator API call (for example an expired session) returns to sign-in.
    const onUnauthorized = () => {
      setState((prev) => (prev.authenticated ? { ...prev, authenticated: false, operator: "" } : prev));
    };
    window.addEventListener("agentscope:unauthorized", onUnauthorized);
    return () => window.removeEventListener("agentscope:unauthorized", onUnauthorized);
  }, []);

  const login = useCallback(async (token: string, operator: string) => {
    const res = await api.login(token, operator);
    setState({ ready: true, authenticated: true, authRequired: true, operator: res.operator || "operator" });
  }, []);

  const logout = useCallback(async () => {
    try {
      await api.logout();
    } catch {
      // Clear the local session state even when the backend is unreachable.
    }
    setState((prev) => ({ ...prev, authenticated: false, operator: "" }));
  }, []);

  const value = useMemo<AuthContextValue>(
    () => ({ ...state, login, logout }),
    [state, login, logout],
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthContextValue {
  return useContext(AuthContext);
}
