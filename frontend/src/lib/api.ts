/** Typed API client. The session lives in an HttpOnly cookie; only the CSRF token is held in memory. */

export type Json = Record<string, unknown>;
export type Page<T> = { items: T[]; total: number; page: number; page_size: number };

export type Session = { username: string; role: string; permissions: string[]; csrf_token: string; expires_at: string };
export type Organisation = { id: string; name: string; description: string; data_mode: string; operating_mode?: string };

export type Asset = {
  id: string;
  asset_type: string;
  canonical_identifier: string;
  display_name: string;
  attributes: Json;
  first_seen_at: string;
  last_seen_at: string;
  lifecycle_status: string;
  environment: string;
  environment_basis: string;
  environment_confidence: string;
  environment_signals: { signal: string; suggests: string; weight: string }[];
  ownership_status: string;
  ownership_confidence: string;
  criticality: string;
  source_class: string;
  live_verified: boolean;
  merged_into_id: string | null;
  technology_summary: string[];
  endpoint_count: number;
};
export type AssetDetail = Asset & {
  observations: {
    id: string;
    scan_job_id: string | null;
    source_name: string;
    observed_value: Json;
    observed_at: string;
    evidence_id: string;
    confidence: string;
  }[];
  relationships: {
    id: string;
    direction: "outgoing" | "incoming";
    relationship_type: string;
    basis: string;
    confidence: string;
    evidence_id: string;
    last_seen_at: string;
    asset_id: string;
    asset_name: string;
    asset_type: string;
  }[];
  notes: { id: string; author: string; body: string; created_at: string }[];
  merged_duplicates: string[];
};
export type Endpoint = {
  id: string;
  asset_id: string;
  asset_name: string;
  method: string;
  path: string;
  parameter_names: string[];
  api_type: string;
  api_version: string;
  content_type: string;
  response_status: number | null;
  authentication: string;
  documentation_reference: string;
  basis: string;
  discovery_source: string;
  first_seen_at: string;
  last_seen_at: string;
  evidence_id: string;
};
export type Technology = {
  id: string;
  asset_id: string;
  asset_name: string;
  product: string;
  product_raw: string;
  category: string;
  version: string;
  version_status: string;
  rule_id: string;
  confidence: string;
  conflict: boolean;
  first_seen_at: string;
  last_seen_at: string;
  evidence_id: string;
};
export type Evidence = {
  id: string;
  evidence_type: string;
  source_name: string;
  source_reference: string;
  collector: string;
  source_class: string;
  collected_at: string;
  content_hash: string;
  redactions: number;
  truncated: boolean;
  scan_job_id: string | null;
};
export type EvidenceDetail = Evidence & { content: string; hash_verified: boolean; expired_at: string | null };
export type Job = {
  id: string;
  scope_id: string | null;
  profile: string;
  status: string;
  control: string;
  requested_by: string;
  retry_of: string | null;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
  request_count: number;
  error_count: number;
  blocked_count: number;
  status_histogram: Record<string, number>;
  result: {
    assets?: number;
    endpoints?: number;
    technologies?: number;
    external_references?: number;
    changes?: number;
    partial?: boolean;
    dataset?: string;
    imported?: number;
    rejected?: { index: number; reason: string }[];
  };
  stop_reason: string;
  synthetic_lab: boolean;
  retryable: boolean;
};
export type Change = { kind: string; change: string; key: string; before: Json | null; after: Json | null };
export type Limits = {
  max_requests_per_job: number;
  max_requests_per_day: number;
  max_concurrency: number;
  min_delay_ms: number;
  max_depth: number;
  timeout_seconds: number;
  stop_conditions: string[];
};
export type JobDetail = Job & {
  scope_snapshot: {
    name?: string;
    scope_type?: string;
    targets?: string[];
    addresses?: string[];
    categories?: string[];
    authorisation_reference?: string;
    authorising_contact?: string;
    expires_at?: string;
    decision?: string;
    limits?: Limits;
  };
  events: { id: string; kind: string; message: string; created_at: string }[];
  changes: Change[];
  baseline_job_id: string | null;
};
export type Scope = {
  id: string;
  approval_id?: string | null;
  name: string;
  scope_type: string;
  hosts: { host: string; include_subdomains: boolean }[];
  approved_ips: string[];
  ports: number[];
  url_prefixes: string[];
  prohibited_paths: string[];
  allowed_methods: string[];
  allowed_categories: string[];
  max_requests_per_job: number;
  max_requests_per_day: number;
  max_concurrency: number;
  min_delay_ms: number;
  max_depth: number;
  window_start: string;
  window_end: string;
  starts_at: string;
  expires_at: string;
  authorising_contact: string;
  authorisation_reference: string;
  status: string;
  kill_switch: boolean;
  permitted: boolean;
  state_code: string;
  state_reason: string;
  requests_last_day: number;
};
export type Preview = {
  allowed: boolean;
  code: string;
  reason: string;
  profile: string;
  categories: string[];
  targets: { url: string; allowed: boolean; code: string; reason: string; address: string | null }[];
  scope_name: string;
  authorisation_reference: string;
  expires_at: string;
  limits: Limits;
};
export type Approval = {
  id: string;
  organisation_id: string;
  name: string;
  reference: string;
  status: string;
  scope_type: string;
  hosts: { host: string; include_subdomains: boolean }[];
  approved_ips: string[];
  ports: number[];
  allowed_methods: string[];
  allowed_categories: string[];
  max_requests_per_job: number;
  max_requests_per_day: number;
  min_delay_ms: number;
  max_depth: number;
  window_start: string;
  window_end: string;
  starts_at: string;
  expires_at: string;
  source_addresses: string;
  emergency_contact: string;
  stop_conditions: string;
  production_exploitation_excluded: boolean;
  authenticated_testing_allowed: boolean;
  third_parties_included: boolean;
  checklist: Record<string, string>;
  document_hash: string;
  requested_by: string;
  requested_by_role: string;
  requested_at: string;
  approved_by: string;
  approved_by_role: string;
  approved_at: string | null;
  decision_reason: string;
  revoked_by: string;
  revoked_at: string | null;
  revoke_reason: string;
  valid: boolean;
  validity_code: string;
  validity_reason: string;
};
export type ApprovalsResponse = {
  server_enabled: boolean;
  hosted: boolean;
  checklist_items: string[];
  items: Approval[];
};
export type AuditEvent = {
  id: string;
  created_at: string;
  actor: string;
  actor_type: string;
  action: string;
  object_type: string;
  object_id: string;
  outcome: string;
  summary: string;
  reason: string;
  correlation_id: string;
};
export type Overview = {
  generated_at: string;
  metrics: { assets: number; new_assets: number; needs_review: number; endpoints: number; unknown_environment: number };
  coverage: { fresh: number; stale: number; not_assessed: number; stale_after_days: number };
  assets_by_type: { type: string; count: number }[];
  endpoints_by_basis: Record<string, number>;
  last_completed_scan: Job | null;
  active_jobs: number;
  recent_jobs: Job[];
  recent_changes: (Change & { job_id: string; detected_at: string; partial: boolean })[];
};
export type Health = {
  environment: string;
  version: string;
  emergency_stop: boolean;
  api_memory_mb: number;
  services: { name: string; state: string; detail: string; checked_at: string | null; response_ms?: number }[];
};
export type SearchResult = {
  assets: { id: string; name: string; type: string; seen: string }[];
  endpoints: { id: string; path: string; method: string; basis: string }[];
  technologies: { product: string; count: number }[];
  evidence?: { id: string; type: string; source_name: string; source_reference: string; score: number }[];
};

export class ApiError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    message: string,
    readonly correlationId = "",
  ) {
    super(message);
  }
}

let csrf = "";
let onSignedOut: () => void = () => {};
export const setCsrf = (token: string) => void (csrf = token);
export const setSignedOutHandler = (handler: () => void) => void (onSignedOut = handler);

export async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  let reply: Response;
  try {
    reply = await fetch(`/api/v1${path}`, { credentials: "same-origin", ...init });
  } catch (cause) {
    if (init.signal?.aborted) throw cause;
    throw new ApiError(0, "UNREACHABLE", "The KavachSetu API is not responding. Check that it is running.");
  }
  if (reply.status === 204) return undefined as T;
  const body = reply.headers.get("content-type")?.includes("json") ? await reply.json() : null;
  if (!reply.ok) {
    const error = body?.error ?? { code: "HTTP_ERROR", message: `The request failed with status ${reply.status}` };
    if (reply.status === 401 && path !== "/auth/login") onSignedOut();
    throw new ApiError(reply.status, error.code, error.message, error.correlation_id);
  }
  return body as T;
}

export const get = <T>(path: string, signal?: AbortSignal) => request<T>(path, { signal });

export const post = <T>(path: string, body?: unknown, headers: Record<string, string> = {}) =>
  request<T>(path, {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf, ...headers },
    body: typeof body === "string" ? body : JSON.stringify(body ?? {}),
  });

export const del = (path: string) => request<void>(path, { method: "DELETE", headers: { "X-CSRF-Token": csrf } });

/** CSV goes through fetch so that a refusal shows as an error instead of a broken download. */
export async function download(path: string): Promise<void> {
  const reply = await fetch(`/api/v1${path}`, { credentials: "same-origin" });
  if (!reply.ok) {
    const error = (await reply.json()).error;
    throw new ApiError(reply.status, error.code, error.message, error.correlation_id);
  }
  const name = /filename="([^"]+)"/.exec(reply.headers.get("content-disposition") ?? "")?.[1] ?? "export.csv";
  const url = URL.createObjectURL(await reply.blob());
  const link = document.createElement("a");
  link.href = url;
  link.download = name;
  link.click();
  URL.revokeObjectURL(url);
}
