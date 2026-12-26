"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import type { DependencyList } from "react";
import { errorMessage } from "./api";

interface LoaderState<T> {
  data: T | null;
  error: string | null;
  loading: boolean;
  refreshing: boolean;
}

/**
 * Run an async loader on mount and whenever serialized deps change.
 * Keeps the previous data during refreshes, ignores stale responses and aborts on unmount.
 */
export function useLoader<T>(
  loader: (signal: AbortSignal) => Promise<T>,
  deps: DependencyList,
  options: { intervalMs?: number } = {},
) {
  const [state, setState] = useState<LoaderState<T>>({
    data: null,
    error: null,
    loading: true,
    refreshing: false,
  });
  const loaderRef = useRef(loader);
  loaderRef.current = loader;
  const seqRef = useRef(0);
  const abortRef = useRef<AbortController | null>(null);
  const dataRef = useRef<T | null>(null);
  dataRef.current = state.data;
  const depsKey = JSON.stringify(deps);
  const intervalMs = options.intervalMs ?? 0;

  const execute = useCallback(async (forceLoading = false) => {
    const seq = ++seqRef.current;
    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;
    setState((prev) => ({
      ...prev,
      loading: forceLoading || prev.data === null,
      refreshing: prev.data !== null,
      error: forceLoading ? null : prev.error,
    }));
    try {
      const data = await loaderRef.current(controller.signal);
      if (seq !== seqRef.current || controller.signal.aborted) return;
      setState({ data, error: null, loading: false, refreshing: false });
    } catch (err) {
      if (seq !== seqRef.current || controller.signal.aborted) return;
      const aborted = (err as Error)?.name === "AbortError";
      if (aborted) return;
      setState((prev) => ({
        ...prev,
        loading: false,
        refreshing: false,
        error: errorMessage(err),
      }));
    }
  }, []);

  useEffect(() => {
    void execute(true);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [depsKey, execute]);

  useEffect(() => {
    if (!intervalMs) return;
    const timer = setInterval(() => {
      if (typeof document !== "undefined" && document.visibilityState === "hidden") return;
      void execute(false);
    }, intervalMs);
    return () => clearInterval(timer);
  }, [intervalMs, execute]);

  useEffect(() => {
    return () => {
      seqRef.current += 1;
      abortRef.current?.abort();
    };
  }, []);

  const reload = useCallback(() => {
    void execute(false);
  }, [execute]);

  const retry = useCallback(() => {
    void execute(true);
  }, [execute]);

  const setData = useCallback((updater: T | null | ((prev: T | null) => T | null)) => {
    setState((prev) => ({
      ...prev,
      data: typeof updater === "function" ? (updater as (p: T | null) => T | null)(prev.data) : updater,
    }));
  }, []);

  return { ...state, reload, retry, setData, setError: (error: string | null) => setState((prev) => ({ ...prev, error })) };
}

export function useDebouncedValue<T>(value: T, delayMs = 300): T {
  const [debounced, setDebounced] = useState(value);
  useEffect(() => {
    const timer = setTimeout(() => setDebounced(value), delayMs);
    return () => clearTimeout(timer);
  }, [value, delayMs]);
  return debounced;
}

/** Read and update a single URL query parameter without Next router (static export friendly). */
export function useUrlParam(key: string): [string, (value: string) => void, boolean] {
  const [value, setValue] = useState("");
  const [ready, setReady] = useState(false);

  useEffect(() => {
    const read = () => {
      const params = new URLSearchParams(window.location.search);
      setValue(params.get(key) ?? "");
    };
    read();
    setReady(true);
    window.addEventListener("popstate", read);
    return () => window.removeEventListener("popstate", read);
  }, [key]);

  const update = useCallback(
    (next: string) => {
      const url = new URL(window.location.href);
      if (next) url.searchParams.set(key, next);
      else url.searchParams.delete(key);
      window.history.replaceState({}, "", url.toString());
      setValue(next);
    },
    [key],
  );

  return [value, update, ready];
}
