"use client";

import { Check, Copy } from "lucide-react";
import { useMemo, useState, type ReactNode } from "react";
import { prettyJson } from "@/lib/format";
import { cn } from "@/lib/utils";

interface JsonViewerProps {
  value: unknown;
  title?: string;
  className?: string;
  maxHeight?: number | string;
  copyable?: boolean;
  compact?: boolean;
  emptyLabel?: string;
}

const TOKEN_RE = /("(?:\\.|[^"\\])*")(\s*:)?|\b(true|false|null)\b|-?\b\d+(?:\.\d+)?(?:[eE][+-]?\d+)?\b/g;

function highlight(text: string): ReactNode[] {
  const nodes: ReactNode[] = [];
  let lastIndex = 0;
  let match: RegExpExecArray | null;
  let key = 0;
  TOKEN_RE.lastIndex = 0;
  while ((match = TOKEN_RE.exec(text)) !== null) {
    if (match.index > lastIndex) {
      nodes.push(
        <span key={`p-${key++}`} className="text-slate-500">
          {text.slice(lastIndex, match.index)}
        </span>,
      );
    }
    const [full, str, colon, literal] = match;
    if (str !== undefined) {
      if (colon) {
        nodes.push(
          <span key={`k-${key++}`}>
            <span className="text-cyan-300">{str}</span>
            <span className="text-slate-500">{colon}</span>
          </span>,
        );
      } else {
        nodes.push(
          <span key={`s-${key++}`} className="text-emerald-300">
            {str}
          </span>,
        );
      }
    } else if (literal !== undefined) {
      const isNull = literal === "null";
      nodes.push(
        <span key={`l-${key++}`} className={isNull ? "text-slate-500" : "text-orange-300"}>
          {literal}
        </span>,
      );
    } else {
      nodes.push(
        <span key={`n-${key++}`} className="text-violet-300">
          {full}
        </span>,
      );
    }
    lastIndex = match.index + full.length;
  }
  if (lastIndex < text.length) {
    nodes.push(
      <span key={`p-${key++}`} className="text-slate-500">
        {text.slice(lastIndex)}
      </span>,
    );
  }
  return nodes;
}

export function JsonViewer({
  value,
  title,
  className,
  maxHeight = 420,
  copyable = true,
  compact = false,
  emptyLabel = "No captured payload",
}: JsonViewerProps) {
  const [copied, setCopied] = useState(false);
  const isEmpty = value === undefined || value === null || value === "";
  const text = useMemo(() => (isEmpty ? "" : prettyJson(value)), [value, isEmpty]);
  const nodes = useMemo(() => (isEmpty ? [] : highlight(text)), [text, isEmpty]);

  const handleCopy = async () => {
    if (isEmpty) return;
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1600);
    } catch {
      // Clipboard can be unavailable in non-secure contexts; do nothing.
    }
  };

  const copyLabel = (
    <>
      {copied ? <Check className="size-3 text-emerald-400" /> : <Copy className="size-3" />}
      {copied ? "Copied" : "Copy"}
    </>
  );
  const copyClasses =
    "inline-flex cursor-pointer items-center gap-1 rounded-md border border-border bg-[#0b121b]/90 px-2 py-1 text-[10px] font-medium text-slate-400 transition-all hover:border-cyan-500/30 hover:text-cyan-200";

  return (
    <div className={cn("relative overflow-hidden rounded-lg border border-border bg-[#060a10]", className)}>
      {title ? (
        <div className="flex items-center justify-between gap-2 border-b border-border bg-[#0a1018] px-3 py-2">
          <span className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">{title}</span>
          {copyable && !isEmpty && (
            <button type="button" onClick={handleCopy} className={copyClasses} aria-label={copied ? "Copied JSON" : "Copy JSON"}>
              {copyLabel}
            </button>
          )}
        </div>
      ) : copyable && !isEmpty ? (
        <button
          type="button"
          onClick={handleCopy}
          className={cn("absolute right-2 top-2 z-10 opacity-80 backdrop-blur hover:opacity-100", copyClasses)}
          aria-label={copied ? "Copied JSON" : "Copy JSON"}
        >
          {copyLabel}
        </button>
      ) : null}

      {isEmpty ? (
        <div className="flex min-h-[84px] items-center justify-center px-4 py-6 text-center text-xs text-slate-500">{emptyLabel}</div>
      ) : (
        <div className="scrollbar-thin overflow-auto" style={{ maxHeight: typeof maxHeight === "number" && title ? Math.max(120, maxHeight - 38) : maxHeight }}>
          <pre
            className={cn(
              "whitespace-pre font-mono leading-relaxed text-slate-300",
              compact ? "p-3 text-[11px]" : "p-4 text-xs",
              !title && copyable && "pr-24 pt-4",
            )}
          >
            <code>{nodes}</code>
          </pre>
        </div>
      )}
    </div>
  );
}
