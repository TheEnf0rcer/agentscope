"use client";

import { createContext, createElement, useCallback, useContext, useEffect, useMemo, useRef, useState } from "react";
import type { ReactNode } from "react";
import { wsUrl } from "./api";
import type { WsMessage } from "./types";

type LiveStatus = "connecting" | "connected" | "disconnected";

interface LiveContextValue {
  status: LiveStatus;
  lastEvent: WsMessage | null;
  subscribe: (listener: (msg: WsMessage) => void) => () => void;
}

const LiveContext = createContext<LiveContextValue>({
  status: "disconnected",
  lastEvent: null,
  subscribe: () => () => undefined,
});

export function LiveProvider({ children }: { children: ReactNode }) {
  const [status, setStatus] = useState<LiveStatus>("connecting");
  const [lastEvent, setLastEvent] = useState<WsMessage | null>(null);
  const listenersRef = useRef<Set<(msg: WsMessage) => void>>(new Set());

  useEffect(() => {
    let disposed = false;
    let socket: WebSocket | null = null;
    let retry = 0;
    let timer: ReturnType<typeof setTimeout> | null = null;

    const connect = () => {
      if (disposed) return;
      const url = wsUrl();
      if (!url) return;
      setStatus((prev) => (prev === "connected" ? prev : "connecting"));
      try {
        socket = new WebSocket(url);
      } catch {
        scheduleReconnect();
        return;
      }

      socket.onopen = () => {
        if (disposed) {
          socket?.close();
          return;
        }
        retry = 0;
        setStatus("connected");
      };

      socket.onmessage = (event) => {
        try {
          const msg = JSON.parse(String(event.data)) as WsMessage;
          if (!msg || typeof msg.type !== "string") return;
          if (msg.type === "hello") {
            setStatus("connected");
            return;
          }
          setLastEvent(msg);
          listenersRef.current.forEach((listener) => {
            try {
              listener(msg);
            } catch {
              // a broken listener must not stop other subscribers
            }
          });
        } catch {
          // ignore malformed frames
        }
      };

      socket.onerror = () => {
        // onclose performs reconnection
      };

      socket.onclose = () => {
        if (disposed) return;
        setStatus("disconnected");
        scheduleReconnect();
      };
    };

    const scheduleReconnect = () => {
      if (disposed) return;
      if (timer) clearTimeout(timer);
      const delay = Math.min(15000, 1000 * 2 ** retry);
      retry = Math.min(retry + 1, 5);
      timer = setTimeout(connect, delay);
    };

    connect();

    const onOnline = () => {
      if (socket && socket.readyState !== WebSocket.OPEN && socket.readyState !== WebSocket.CONNECTING) {
        if (timer) clearTimeout(timer);
        retry = 0;
        connect();
      }
    };
    window.addEventListener("online", onOnline);

    return () => {
      disposed = true;
      if (timer) clearTimeout(timer);
      window.removeEventListener("online", onOnline);
      if (socket) {
        socket.onopen = null;
        socket.onmessage = null;
        socket.onerror = null;
        socket.onclose = null;
        socket.close();
      }
    };
  }, []);

  const subscribe = useCallback((listener: (msg: WsMessage) => void) => {
    listenersRef.current.add(listener);
    return () => {
      listenersRef.current.delete(listener);
    };
  }, []);

  const value = useMemo<LiveContextValue>(() => ({ status, lastEvent, subscribe }), [status, lastEvent, subscribe]);

  return createElement(LiveContext.Provider, { value }, children);
}

export function useLiveStatus(): LiveStatus {
  return useContext(LiveContext).status;
}

export function useLiveSubscribe(handler: (msg: WsMessage) => void, types?: string[]): void {
  const { subscribe } = useContext(LiveContext);
  const handlerRef = useRef(handler);
  handlerRef.current = handler;
  const typesKey = types?.join(",") ?? "*";

  useEffect(() => {
    const allowed = typesKey === "*" ? null : new Set(typesKey.split(","));
    return subscribe((msg) => {
      if (allowed && !allowed.has(msg.type)) return;
      handlerRef.current(msg);
    });
  }, [subscribe, typesKey]);
}

/** Subscribe to live events and debounce bursts into one callback. */
export function useLiveRefresh(
  callback: () => void,
  types: string[],
  debounceMs = 450,
): void {
  const callbackRef = useRef(callback);
  callbackRef.current = callback;
  const timerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  const handler = useCallback(() => {
    if (timerRef.current) clearTimeout(timerRef.current);
    timerRef.current = setTimeout(() => {
      timerRef.current = null;
      callbackRef.current();
    }, debounceMs);
  }, [debounceMs]);

  useLiveSubscribe(handler, types);

  useEffect(() => {
    return () => {
      if (timerRef.current) clearTimeout(timerRef.current);
    };
  }, []);
}
