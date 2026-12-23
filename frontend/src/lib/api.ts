import type {
  AssessmentRecord,
  CvePage,
  CveSummary,
  DashboardAnalytics,
  DashboardSummary,
  DemoTarget,
  Finding,
  ModuleInfo,
  Target,
  TargetCreatePayload,
  TargetOptions,
  ValidationStatus,
} from "./types";

// The optional legacy shared token (X-API-Token) and the per-user login
// session token (X-Session-Token) are both kept in sessionStorage only
// (cleared when the tab closes). Target API keys are never handled here.
const TOKEN_KEY = "nulltrace.session.token";
const USER_TOKEN_KEY = "nulltrace.user.token";
// A platform administrator may work inside another workspace; the choice is
// kept for this tab only. Everyone else is always in their own workspace,
// and the server refuses the header from them.
const WORKSPACE_KEY = "nulltrace.workspace.id";

function readStore(key: string): string {
  try {
    return sessionStorage.getItem(key) ?? "";
  } catch {
    return "";
  }
}

function writeStore(key: string, value: string): void {
  try {
    if (value) sessionStorage.setItem(key, value);
    else sessionStorage.removeItem(key);
  } catch {
    // Session storage unavailable; token applies for this page load only.
  }
}

export function getSessionToken(): string {
  return readStore(TOKEN_KEY);
}

export function setSessionToken(token: string): void {
  writeStore(TOKEN_KEY, token);
}

export function getUserToken(): string {
  return readStore(USER_TOKEN_KEY);
}

export function setUserToken(token: string): void {
  writeStore(USER_TOKEN_KEY, token);
}

export function getSelectedWorkspace(): string {
  return readStore(WORKSPACE_KEY);
}

export function setSelectedWorkspace(id: number | null): void {
  writeStore(WORKSPACE_KEY, id === null ? "" : String(id));
}

function authHeaders(): Record<string, string> {
  const headers: Record<string, string> = {};

  const token = getSessionToken();
  if (token) headers["X-API-Token"] = token;

  const userToken = getUserToken();
  if (userToken) headers["X-Session-Token"] = userToken;

  const workspace = getSelectedWorkspace();
  if (workspace) headers["X-Workspace-Id"] = workspace;

  return headers;
}

export interface WorkspaceRef {
  id: number;
  name: string;
  slug: string;
}

export interface Workspace extends WorkspaceRef {
  created_at: string;
  users: number;
  targets: number;
  assessments: number;
  findings: number;
}

export interface Me {
  username: string;
  role: string;
  authenticated: boolean;
  platform_admin: boolean;
  workspace: WorkspaceRef;
  /** Whether this server encrypts stored prompts, reports and findings. */
  encryption: boolean;
}

/** A credential in the workspace's vault. Its value is never sent back. */
export interface VaultSecret {
  id: number;
  name: string;
  hosts: string[];
  created_at: string;
  created_by: string;
  last_used_at: string | null;
  used_by: string[];
}

export interface EncryptionStatus {
  enabled: boolean;
  fields: Record<string, { encrypted: number; clear: number }>;
}

export interface PlatformUser {
  id: number;
  username: string;
  role: string;
  created_at: string;
  disabled: boolean;
  platform_admin: boolean;
}

export interface AuthStatus {
  setup_mode: boolean;
  authenticated: boolean;
  user: {
    username: string;
    role: string;
    platform_admin?: boolean;
    workspace?: WorkspaceRef;
  } | null;
}

export class ApiError extends Error {
  status: number;

  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const headers: Record<string, string> = {
    ...(init?.headers as Record<string, string> | undefined),
    ...authHeaders(),
  };

  if (init?.body) headers["Content-Type"] = "application/json";

  const response = await fetch(path, { ...init, headers });

  if (!response.ok) {
    let detail = `Request failed (${response.status})`;
    try {
      const data = (await response.json()) as { detail?: unknown };
      if (typeof data.detail === "string") detail = data.detail;
    } catch {
      // Non-JSON error body; keep the generic message.
    }
    throw new ApiError(response.status, detail);
  }

  if (response.status === 204) return undefined as T;

  return (await response.json()) as T;
}

export const api = {
  health: () => request<{ status: string }>("/api/health"),
  version: () => request<{ project: string; version: string }>("/api/version"),

  authStatus: () => request<AuthStatus>("/api/auth/status"),
  login: async (username: string, password: string) => {
    const result = await request<{
      token: string;
      role: string;
      username: string;
    }>("/api/auth/login", {
      method: "POST",
      body: JSON.stringify({ username, password }),
    });
    setSelectedWorkspace(null);
    setUserToken(result.token);
    return result;
  },
  logout: async () => {
    try {
      await request<void>("/api/auth/logout", { method: "POST" });
    } finally {
      setUserToken("");
      setSelectedWorkspace(null);
    }
  },
  me: () => request<Me>("/api/auth/me"),

  workspaces: () => request<Workspace[]>("/api/workspaces"),
  createWorkspace: (name: string) =>
    request<WorkspaceRef>("/api/workspaces", {
      method: "POST",
      body: JSON.stringify({ name }),
    }),
  deleteWorkspace: (id: number, confirmName: string) =>
    request<{ deleted: number; removed: Record<string, number> }>(
      `/api/workspaces/${id}?confirm=${encodeURIComponent(confirmName)}`,
      { method: "DELETE" },
    ),

  secrets: () => request<VaultSecret[]>("/api/secrets"),
  createSecret: (payload: { name: string; hosts: string; value: string }) =>
    request<{ id: number; name: string }>("/api/secrets", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  deleteSecret: (id: number) =>
    request<void>(`/api/secrets/${id}`, { method: "DELETE" }),
  encryptionStatus: () => request<EncryptionStatus>("/api/encryption"),

  users: () => request<PlatformUser[]>("/api/users"),
  createUser: (payload: { username: string; password: string; role: string }) =>
    request<{ id: number }>("/api/users", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  setUserDisabled: (id: number, disabled: boolean) =>
    request<void>(`/api/users/${id}/disable?disabled=${disabled}`, {
      method: "PATCH",
    }),

  modules: () => request<ModuleInfo[]>("/api/modules"),

  demoTargets: () => request<DemoTarget[]>("/api/demo-targets"),

  targets: () => request<Target[]>("/api/targets"),
  targetOptions: () => request<TargetOptions>("/api/target-options"),
  createTarget: (payload: TargetCreatePayload) =>
    request<{ id: number }>("/api/targets", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  deleteTarget: (id: number) =>
    request<void>(`/api/targets/${id}`, { method: "DELETE" }),

  assessments: () => request<AssessmentRecord[]>("/api/assessments"),
  assessment: (id: string) => request<AssessmentRecord>(`/api/assessments/${id}`),
  createAssessment: (payload: {
    target_id: string;
    profile: string;
    modules?: string[] | null;
    max_requests?: number | null;
    timeout?: number | null;
    allow_network?: boolean;
    secure_variant?: boolean;
  }) =>
    request<AssessmentRecord>("/api/assessments", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  assessmentFindings: (id: string) =>
    request<Finding[]>(`/api/assessments/${id}/findings`),
  deleteAssessment: (id: string) =>
    request<void>(`/api/assessments/${id}`, { method: "DELETE" }),
  deleteAssessments: (ids: string[]) =>
    request<{
      deleted: string[];
      deleted_count: number;
      not_found: string[];
      skipped_running: string[];
    }>("/api/assessments/delete-batch", {
      method: "POST",
      body: JSON.stringify({ ids }),
    }),

  findings: (filters: Record<string, string | undefined> = {}) => {
    const params = new URLSearchParams();
    for (const [key, value] of Object.entries(filters)) {
      if (value) params.set(key, value);
    }
    const query = params.toString();
    return request<Finding[]>(`/api/findings${query ? `?${query}` : ""}`);
  },
  finding: (id: string) => request<Finding>(`/api/findings/${id}`),
  reviewFinding: (id: string, validation_status: ValidationStatus, note: string) =>
    request<Finding>(`/api/findings/${id}/review`, {
      method: "PATCH",
      body: JSON.stringify({ validation_status, note }),
    }),

  reportUrl: (assessmentId: string, format: "json" | "markdown") =>
    `/api/assessments/${assessmentId}/report?format=${format}`,

  downloadReport: async (assessmentId: string, format: "json" | "markdown") => {
    // The same credentials as every other request: the login session and
    // the selected workspace, not only the optional shared token.
    const response = await fetch(api.reportUrl(assessmentId, format), {
      headers: authHeaders(),
    });
    if (!response.ok) throw new ApiError(response.status, "Download failed.");
    const blob = await response.blob();
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = `${assessmentId}.${format === "json" ? "json" : "md"}`;
    anchor.click();
    URL.revokeObjectURL(url);
  },

  cves: (filters: Record<string, string | undefined> = {}) => {
    const params = new URLSearchParams();
    for (const [key, value] of Object.entries(filters)) {
      if (value) params.set(key, value);
    }
    const query = params.toString();
    return request<CvePage>(`/api/cves${query ? `?${query}` : ""}`);
  },
  cveSummary: () => request<CveSummary>("/api/cves/summary"),

  dashboardSummary: () => request<DashboardSummary>("/api/dashboard/summary"),
  dashboardAnalytics: () =>
    request<DashboardAnalytics>("/api/dashboard/analytics"),
};
