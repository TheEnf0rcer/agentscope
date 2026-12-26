import type {
  AgentCreateInput,
  AgentCredentialResponse,
  AgentDetailRecord,
  AgentListResponse,
  AgentRecord,
  AgentUpdateInput,
  Approval,
  ApprovalListResponse,
  AuditListResponse,
  AuthSession,
  AuthStatus,
  DashboardData,
  DecisionListResponse,
  EvalRequest,
  Finding,
  FindingQuery,
  FindingsResponse,
  InventoryResponse,
  LabResponse,
  LabRunResponse,
  PermissionDriftResponse,
  PermissionMatrix,
  PermissionSnapshot,
  PolicyEvaluateResponse,
  PolicyResponse,
  ProvenanceAnalysisResponse,
  ProvenanceGraph,
  ProvenanceNodeDetail,
  ProvenanceQuery,
  TrafficDetail,
  TrafficListResponse,
  TrafficQuery,
  TraceCompare,
  TraceDetail,
  TraceListResponse,
} from "./types";

export class ApiError extends Error {
  status: number;
  code: string;
  details?: Record<string, unknown>;

  constructor(message: string, status: number, code = "request_failed", details?: Record<string, unknown>) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

const RAW_BASE = process.env.NEXT_PUBLIC_API_BASE ?? "";

export function apiBase(): string {
  return RAW_BASE.replace(/\/+$/, "");
}

export function apiUrl(path: string, params?: Record<string, string | number | boolean | undefined | null>): string {
  const base = apiBase();
  const normalized = path.startsWith("/") ? path : `/${path}`;
  const query = buildQuery(params);
  return `${base}${normalized}${query ? `?${query}` : ""}`;
}

export function buildQuery(params?: Record<string, string | number | boolean | undefined | null>): string {
  if (!params) return "";
  const sp = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value === undefined || value === null || value === "") continue;
    sp.set(key, String(value));
  }
  return sp.toString();
}

export function wsUrl(): string {
  const base = apiBase();
  if (base) {
    try {
      const url = new URL(base, typeof window !== "undefined" ? window.location.origin : "http://localhost");
      url.protocol = url.protocol === "https:" ? "wss:" : "ws:";
      url.pathname = `${url.pathname.replace(/\/+$/, "")}/api/v1/ws`;
      url.search = "";
      return url.toString();
    } catch {
      // fall through to same-origin
    }
  }
  if (typeof window === "undefined") return "";
  const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
  return `${proto}//${window.location.host}/api/v1/ws`;
}

export async function apiFetch<T>(path: string, init?: RequestInit & { params?: Record<string, string | number | boolean | undefined | null> }): Promise<T> {
  const { params, ...rest } = init ?? {};
  const url = apiUrl(path, params);
  const headers = new Headers(rest.headers);
  if (rest.body && !headers.has("Content-Type")) headers.set("Content-Type", "application/json");
  headers.set("Accept", "application/json");

  let response: Response;
  try {
    response = await fetch(url, { ...rest, headers, cache: "no-store" });
  } catch (err) {
    if ((err as Error)?.name === "AbortError") throw err;
    throw new ApiError("Cannot reach the AgentScope backend. Is it running?", 0, "network_error");
  }

  if (!response.ok) {
    if (response.status === 401 && typeof window !== "undefined" && !path.startsWith("/api/v1/auth/")) {
      // The operator session expired or was cleared; the shell returns to sign-in.
      window.dispatchEvent(new Event("agentscope:unauthorized"));
    }
    let code = "request_failed";
    let message = `Request failed with HTTP ${response.status}`;
    let details: Record<string, unknown> | undefined;
    try {
      const body = await response.json();
      if (body?.error) {
        code = body.error.code ?? code;
        message = body.error.message ?? message;
        details = body.error.details;
      } else if (typeof body?.message === "string") {
        message = body.message;
      }
    } catch {
      // keep the generic message
    }
    throw new ApiError(message, response.status, code, details);
  }

  if (response.status === 204) return undefined as T;
  const text = await response.text();
  if (!text) return undefined as T;
  try {
    return JSON.parse(text) as T;
  } catch {
    throw new ApiError("The backend returned a non-JSON response.", response.status, "invalid_response");
  }
}

export function errorMessage(err: unknown): string {
  if (err instanceof ApiError) return err.message;
  if (err instanceof Error) return err.message;
  return "An unexpected error occurred.";
}

export const api = {
  authStatus(signal?: AbortSignal): Promise<AuthStatus> {
    return apiFetch<AuthStatus>("/api/v1/auth/status", { signal });
  },
  login(token: string, operator: string): Promise<AuthSession> {
    return apiFetch<AuthSession>("/api/v1/auth/login", { method: "POST", body: JSON.stringify({ token, operator }) });
  },
  logout(): Promise<AuthSession> {
    return apiFetch<AuthSession>("/api/v1/auth/logout", { method: "POST" });
  },
  audit(
    params: { action?: string; actor?: string; target_type?: string; target_id?: string; limit?: number; offset?: number } = {},
    signal?: AbortSignal,
  ): Promise<AuditListResponse> {
    return apiFetch<AuditListResponse>("/api/v1/audit", { params: params as Record<string, string | number | undefined>, signal });
  },
  agents(params: { q?: string; status?: string; role?: string } = {}, signal?: AbortSignal): Promise<AgentListResponse> {
    return apiFetch<AgentListResponse>("/api/v1/agents", { params, signal });
  },
  agent(id: string, signal?: AbortSignal): Promise<AgentDetailRecord> {
    return apiFetch<AgentDetailRecord>(`/api/v1/agents/${encodeURIComponent(id)}`, { signal });
  },
  createAgent(payload: AgentCreateInput): Promise<AgentRecord> {
    return apiFetch<AgentRecord>("/api/v1/agents", { method: "POST", body: JSON.stringify(payload) });
  },
  updateAgent(id: string, payload: AgentUpdateInput): Promise<AgentRecord> {
    return apiFetch<AgentRecord>(`/api/v1/agents/${encodeURIComponent(id)}`, { method: "PATCH", body: JSON.stringify(payload) });
  },
  setAgentEnabled(id: string, enabled: boolean): Promise<AgentRecord> {
    return apiFetch<AgentRecord>(`/api/v1/agents/${encodeURIComponent(id)}/${enabled ? "enable" : "disable"}`, { method: "POST" });
  },
  issueAgentCredential(id: string): Promise<AgentCredentialResponse> {
    return apiFetch<AgentCredentialResponse>(`/api/v1/agents/${encodeURIComponent(id)}/credentials`, { method: "POST" });
  },
  rotateAgentCredential(id: string): Promise<AgentCredentialResponse> {
    return apiFetch<AgentCredentialResponse>(`/api/v1/agents/${encodeURIComponent(id)}/credentials/rotate`, { method: "POST" });
  },
  revokeAgentCredential(id: string): Promise<{ agent: AgentRecord }> {
    return apiFetch<{ agent: AgentRecord }>(`/api/v1/agents/${encodeURIComponent(id)}/credentials`, { method: "DELETE" });
  },
  agentActivity(id: string, params: { limit?: number; offset?: number } = {}, signal?: AbortSignal): Promise<AuditListResponse> {
    return apiFetch<AuditListResponse>(`/api/v1/agents/${encodeURIComponent(id)}/activity`, { params, signal });
  },
  permissionMatrix(signal?: AbortSignal): Promise<PermissionMatrix> {
    return apiFetch<PermissionMatrix>("/api/v1/permission-matrix", { signal });
  },
  permissionDrift(limit = 20, signal?: AbortSignal): Promise<PermissionDriftResponse> {
    return apiFetch<PermissionDriftResponse>("/api/v1/permission-drift", { params: { limit }, signal });
  },
  permissionSnapshot(id: string, signal?: AbortSignal): Promise<PermissionSnapshot> {
    return apiFetch<PermissionSnapshot>(`/api/v1/permission-snapshots/${encodeURIComponent(id)}`, { signal });
  },
  dashboard(signal?: AbortSignal): Promise<DashboardData> {
    return apiFetch<DashboardData>("/api/v1/dashboard", { signal });
  },
  traffic(params: TrafficQuery, signal?: AbortSignal): Promise<TrafficListResponse> {
    return apiFetch<TrafficListResponse>("/api/v1/traffic", { params: params as Record<string, string | number | undefined>, signal });
  },
  trafficDetail(id: string, signal?: AbortSignal): Promise<TrafficDetail> {
    return apiFetch<TrafficDetail>(`/api/v1/traffic/${encodeURIComponent(id)}`, { signal });
  },
  inventory(signal?: AbortSignal): Promise<InventoryResponse> {
    return apiFetch<InventoryResponse>("/api/v1/inventory", { signal });
  },
  traces(limit = 50, signal?: AbortSignal): Promise<TraceListResponse> {
    return apiFetch<TraceListResponse>("/api/v1/traces", { params: { limit }, signal });
  },
  trace(id: string, signal?: AbortSignal): Promise<TraceDetail> {
    return apiFetch<TraceDetail>(`/api/v1/traces/${encodeURIComponent(id)}`, { signal });
  },
  compareTraces(a: string, b: string, signal?: AbortSignal): Promise<TraceCompare> {
    return apiFetch<TraceCompare>("/api/v1/traces/compare", { params: { a, b }, signal });
  },
  policy(signal?: AbortSignal): Promise<PolicyResponse> {
    return apiFetch<PolicyResponse>("/api/v1/policy", { signal });
  },
  reloadPolicy(): Promise<PolicyResponse> {
    return apiFetch<PolicyResponse>("/api/v1/policy/reload", { method: "POST" });
  },
  evaluatePolicy(body: EvalRequest): Promise<PolicyEvaluateResponse> {
    return apiFetch<PolicyEvaluateResponse>("/api/v1/policy/evaluate", { method: "POST", body: JSON.stringify(body) });
  },
  decisions(limit = 50, signal?: AbortSignal): Promise<DecisionListResponse> {
    return apiFetch<DecisionListResponse>("/api/v1/decisions", { params: { limit }, signal });
  },
  approvals(status: string | undefined, limit = 100, signal?: AbortSignal): Promise<ApprovalListResponse> {
    return apiFetch<ApprovalListResponse>("/api/v1/approvals", { params: { status, limit }, signal });
  },
  decideApproval(id: string, decision: "approved" | "rejected", note?: string): Promise<Approval> {
    // The backend fills decided_by from the signed-in operator; it is recorded in the audit log.
    return apiFetch<Approval>(`/api/v1/approvals/${encodeURIComponent(id)}/decision`, {
      method: "POST",
      body: JSON.stringify({ decision, note: note ?? "" }),
    });
  },
  findings(params: FindingQuery, signal?: AbortSignal): Promise<FindingsResponse> {
    return apiFetch<FindingsResponse>("/api/v1/findings", { params: params as Record<string, string | number | undefined>, signal });
  },
  finding(id: string, signal?: AbortSignal): Promise<Finding> {
    return apiFetch<Finding>(`/api/v1/findings/${encodeURIComponent(id)}`, { signal });
  },
  updateFindingStatus(id: string, status: string): Promise<Finding> {
    return apiFetch<Finding>(`/api/v1/findings/${encodeURIComponent(id)}`, { method: "PATCH", body: JSON.stringify({ status }) });
  },
  provenanceGraph(params: ProvenanceQuery = {}, signal?: AbortSignal): Promise<ProvenanceGraph> {
    return apiFetch<ProvenanceGraph>("/api/v1/provenance/graph", {
      params: { ...params, findings_only: params.findings_only ? "true" : undefined } as Record<string, string | number | undefined>,
      signal,
    });
  },
  provenanceNode(id: string, signal?: AbortSignal): Promise<ProvenanceNodeDetail> {
    return apiFetch<ProvenanceNodeDetail>(`/api/v1/provenance/nodes/${encodeURIComponent(id)}`, { signal });
  },
  provenanceAnalysis(traceId: string, signal?: AbortSignal): Promise<ProvenanceAnalysisResponse> {
    return apiFetch<ProvenanceAnalysisResponse>(`/api/v1/provenance/analysis/${encodeURIComponent(traceId)}`, { signal });
  },
  reanalyzeProvenance(traceId: string): Promise<ProvenanceAnalysisResponse> {
    return apiFetch<ProvenanceAnalysisResponse>(`/api/v1/provenance/reanalyze/${encodeURIComponent(traceId)}`, { method: "POST" });
  },
  lab(signal?: AbortSignal): Promise<LabResponse> {
    return apiFetch<LabResponse>("/api/v1/lab", { signal });
  },
  runLab(): Promise<LabRunResponse> {
    return apiFetch<LabRunResponse>("/api/v1/lab/run", { method: "POST", body: JSON.stringify({ triggered_by: "operator" }) });
  },
};

function filenameFromDisposition(header: string | null, fallback: string): string {
  if (!header) return fallback;
  const match = /filename="?([^";]+)"?/i.exec(header);
  return match?.[1] ?? fallback;
}

/** Fetch an export endpoint as a blob and trigger a browser download. */
export async function downloadExport(
  path: string,
  params: Record<string, string | number | boolean | undefined | null>,
  fallbackName: string,
): Promise<void> {
  const url = apiUrl(path, params);
  let response: Response;
  try {
    response = await fetch(url, { cache: "no-store" });
  } catch {
    throw new ApiError("Cannot reach the AgentScope backend. Is it running?", 0, "network_error");
  }
  if (!response.ok) {
    let code = "export_failed";
    let message = `Export failed with HTTP ${response.status}`;
    try {
      const body = await response.json();
      if (body?.error?.message) {
        message = body.error.message;
        code = body.error.code ?? code;
      }
    } catch {
      // ignore
    }
    throw new ApiError(message, response.status, code);
  }
  const blob = await response.blob();
  const name = filenameFromDisposition(response.headers.get("Content-Disposition"), fallbackName);
  const objectUrl = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = objectUrl;
  anchor.download = name;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  window.setTimeout(() => URL.revokeObjectURL(objectUrl), 2000);
}
