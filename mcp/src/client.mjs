import { URL } from "node:url";

const BLOCKED_HOSTS = new Set(["169.254.169.254", "metadata.google.internal", "metadata.internal"]);

export function validateBaseUrl(rawUrl, allowLocal = true) {
  const parsed = new URL(rawUrl);
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error(`Unsupported protocol: ${parsed.protocol}`);
  }
  const host = parsed.hostname.toLowerCase();
  if (BLOCKED_HOSTS.has(host)) {
    throw new Error("Blocked cloud metadata host (SSRF protection)");
  }
  if (!allowLocal && (host === "localhost" || host === "127.0.0.1" || host === "::1")) {
    throw new Error("Localhost target disabled by SSRF policy");
  }
  return rawUrl.replace(/\/+$/, "");
}

export async function callBrainApi(path, { method = "GET", body, baseUrl, token } = {}) {
  const resolvedBase = validateBaseUrl(
    baseUrl || process.env.AI_SECURITY_BRAIN_URL || "http://127.0.0.1:8000",
    process.env.ALLOW_LOCAL_BRAIN_URL !== "false"
  );
  if (!path.startsWith("/api/v1/")) {
    throw new Error("Only /api/v1/* endpoints are allowed");
  }
  const headers = { "content-type": "application/json" };
  const authToken = token || process.env.AI_SECURITY_BRAIN_TOKEN;
  if (authToken) {
    headers.authorization = `Bearer ${authToken}`;
  }
  const resp = await fetch(`${resolvedBase}${path}`, {
    method,
    headers,
    body: body ? JSON.stringify(body) : undefined,
  });
  const text = await resp.text();
  let json;
  try {
    json = text ? JSON.parse(text) : {};
  } catch {
    json = { raw: text };
  }
  if (resp.status === 409) {
    return { hitl_required: true, status: 409, detail: json.detail || json };
  }
  if (!resp.ok) {
    throw new Error(`AegisBrain API error ${resp.status}: ${JSON.stringify(json)}`);
  }
  return json;
}
