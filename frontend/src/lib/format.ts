/** One place for dates and backend enum labels. Unknown future values stay readable. */

// en-IN names the Indian zone "IST"; en-GB would print GMT+5:30.
const dateTime = new Intl.DateTimeFormat("en-IN", {
  day: "2-digit",
  month: "short",
  year: "numeric",
  hour: "2-digit",
  minute: "2-digit",
  hour12: false,
  timeZoneName: "short",
});
const clock = new Intl.DateTimeFormat("en-GB", { hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false });

export const formatDate = (value: string | null | undefined) =>
  value ? dateTime.format(new Date(value)) : "Not recorded";
export const formatClock = (value: string) => clock.format(new Date(value));

export function formatAge(value: string | null | undefined, now = Date.now()): string {
  if (!value) return "never";
  const seconds = Math.round((now - new Date(value).getTime()) / 1000);
  if (seconds < 45) return "just now";
  for (const [size, unit] of [
    [86400, "day"],
    [3600, "hour"],
    [60, "minute"],
  ] as const) {
    if (seconds >= size || unit === "minute") {
      const n = Math.max(1, Math.round(seconds / size));
      return `${n} ${unit}${n === 1 ? "" : "s"} ago`;
    }
  }
  return "";
}

export function formatDuration(start: string | null, end: string | null): string {
  if (!start) return "Not started";
  const seconds = Math.max(0, (new Date(end ?? Date.now()).getTime() - new Date(start).getTime()) / 1000);
  return seconds < 90 ? `${seconds.toFixed(seconds < 10 ? 1 : 0)} s` : `${Math.round(seconds / 60)} min`;
}

const LABELS: Record<string, string> = {
  web_application: "Web application",
  ip_address: "IP address",
  external_host: "External host",
  third_party: "Third party",
  mobile_application: "Mobile application",
  third_party_candidate: "Third-party candidate",
  newly_discovered: "New",
  not_seen_in_latest_scan: "Not seen in latest scan",
  retired_candidate: "Retirement candidate",
  version_unknown: "Version unknown",
  not_observed: "Not observed",
  not_documented: "Not documented",
  LOCAL_LAB: "Local lab",
  PASSIVE_INTELLIGENCE: "Passive intelligence",
  AUTHORISED_ASSESSMENT: "Authorised assessment",
  AUTHORISED_LOW_IMPACT: "Authorised low-impact",
  AUTHORISED_ACTIVE_TEST: "Authorised active test",
  PUBLIC_SOURCE: "Public source",
  SIMULATED: "Simulated",
  LIVE_AUTHORISED: "Live authorised",
  pending_second_approval: "Pending second approval",
  serves_certificate: "serves certificate",
  tls_certificate: "TLS certificate",
  "weak-tls-version": "Deprecated TLS version",
  LOW_IMPACT_DISCOVERY: "Low-impact discovery",
  LAB_ACTIVE_TEST: "Lab active test",
  PASSIVE_IMPORT: "Passive import",
  PUBLIC_SEED: "Public seed",
  references_script: "loads a script from",
  references_resource: "loads a resource from",
  links_to: "links to",
  hosted_on: "is hosted on",
  related_to: "is related to",
  certificate_names: "names",
  http_metadata: "HTTP metadata",
  js_parse: "Script parsing",
  api_spec: "API specification",
  endpoint_verification: "Endpoint verification (lab only)",
  dns_lookup: "DNS lookup",
  SYNTHETIC: "Synthetic",
  SYNTHETIC_FIXTURE: "Synthetic fixture",
  PROVIDER: "Intelligence provider",
  applicable_evidence_supported: "Applies, evidence supports it",
  likely_applicable: "Likely applies",
  needs_verification: "Needs verification",
  not_applicable: "Does not apply",
  rejected_false_positive: "Rejected",
  ip: "IP address",
  malicious_ip: "Malicious IP address",
  url: "URL",
  alias_of: "is an alias of",
  mail_handled_by: "has mail handled by",
  dns_served_by: "has DNS served by",
  calls: "calls",
  depends_on: "depends on",
  uses_technology: "uses",
  potentially_affected_by: "may be affected by",
  correlates_with: "correlates with",
  provided_by: "is provided by",
  supports: "supports",
  run_soon: "Run now",
  asset_criticality: "Asset criticality",
  internal_service: "Internal service",
  dns_response: "DNS response",
  http_response: "HTTP response",
  robots_txt: "robots.txt",
  api_specification: "API specification",
  openapi: "OpenAPI document",
  openapi_upload: "Uploaded OpenAPI",
  javascript: "JavaScript text",
};

export function label(value: string | null | undefined): string {
  if (!value) return "Unknown";
  if (LABELS[value]) return LABELS[value];
  const words = value.replace(/[_.]/g, " ");
  return words.charAt(0).toUpperCase() + words.slice(1);
}

/** Stored attribute values are arbitrary JSON from collected content; always render them as text. */
export const asText = (value: unknown): string =>
  value === null || value === undefined || value === ""
    ? "Not recorded"
    : typeof value === "boolean"
      ? value
        ? "Yes"
        : "No"
      : Array.isArray(value)
        ? value.map(asText).join(", ")
        : typeof value === "object"
          ? Object.entries(value)
              .map(([k, v]) => `${label(k)}: ${asText(v)}`)
              .join("; ")
          : String(value);
