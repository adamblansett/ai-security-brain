import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { validateBaseUrl } from "../src/client.mjs";
import { SERVER_VERSION, TOOLS, handleToolCall } from "../src/mcp.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

describe("ai-security-brain-mcp", () => {
  it("exposes all 15 security brain MCP tools", () => {
    const names = TOOLS.map((t) => t.name);
    assert.deepEqual(names, [
      "query_security_graph",
      "simulate_attack_paths",
      "simulate_choke_point_mitigation",
      "ingest_sarif_findings",
      "export_sarif_findings",
      "pull_external_collector",
      "ingest_siem_alerts",
      "check_sso_config",
      "investigate_incident",
      "generate_remediation_patch",
      "check_compliance_blast_radius",
      "verify_audit_chain",
      "validate_k8s_admission",
      "list_collector_schedules",
      "get_executive_report",
    ]);
    const pullTool = TOOLS.find((t) => t.name === "pull_external_collector");
    assert.deepEqual(pullTool.inputSchema.properties.provider.enum, [
      "github",
      "aws_iam",
      "okta_scim",
      "gcp",
      "azure",
    ]);
  });

  it("blocks cloud metadata SSRF targets", () => {
    assert.throws(() => validateBaseUrl("http://169.254.169.254/latest/meta-data/"), /metadata/);
    assert.throws(() => validateBaseUrl("http://127.0.0.1:8000", false), /SSRF/);
    assert.equal(validateBaseUrl("http://127.0.0.1:8000/", true), "http://127.0.0.1:8000");
  });

  it("routes all 15 tool calls to expected /api/v1 endpoints", async () => {
    const seen = [];
    const mockCaller = async (pathStr, opts) => {
      seen.push({ path: pathStr, opts });
      return { ok: true };
    };
    await handleToolCall("query_security_graph", { tenant_id: "t1", query: "phi db" }, mockCaller);
    await handleToolCall("simulate_attack_paths", { tenant_id: "t1" }, mockCaller);
    await handleToolCall(
      "simulate_choke_point_mitigation",
      { tenant_id: "t1", remove_edge_ids: ["e1"] },
      mockCaller
    );
    await handleToolCall(
      "ingest_sarif_findings",
      { tenant_id: "t1", repo_name: "acme/api", sarif: { runs: [] } },
      mockCaller
    );
    await handleToolCall("export_sarif_findings", { tenant_id: "t1" }, mockCaller);
    await handleToolCall(
      "pull_external_collector",
      { tenant_id: "t1", provider: "gcp", dry_run: true },
      mockCaller
    );
    await handleToolCall(
      "ingest_siem_alerts",
      { tenant_id: "t1", provider: "splunk_hec", payload: { event: { search_name: "Test" } } },
      mockCaller
    );
    await handleToolCall("check_sso_config", {}, mockCaller);
    await handleToolCall("investigate_incident", { tenant_id: "t1", title: "Spike" }, mockCaller);
    await handleToolCall(
      "generate_remediation_patch",
      { tenant_id: "t1", patch_kind: "terraform_hcl", title: "Block S3", resource_key: "bucket-a" },
      mockCaller
    );
    await handleToolCall("check_compliance_blast_radius", { tenant_id: "t1" }, mockCaller);
    await handleToolCall("verify_audit_chain", {}, mockCaller);
    await handleToolCall(
      "validate_k8s_admission",
      { review: { request: { uid: "u1" } }, mode: "audit", tenant_id: "t1" },
      mockCaller
    );
    await handleToolCall("list_collector_schedules", { tenant_id: "t1" }, mockCaller);
    await handleToolCall("get_executive_report", { tenant_id: "t1" }, mockCaller);

    assert.equal(seen.length, 15);
    assert.match(seen[12].path, /\/api\/v1\/admission\/validate\?mode=audit&tenant_id=t1/);
    assert.equal(seen[13].path, "/api/v1/collectors/schedules?tenant_id=t1");
    assert.equal(seen[14].path, "/api/v1/reports/executive.json?tenant_id=t1");
  });

  it("keeps server.json, package.json, and SERVER_VERSION aligned within registry limits", () => {
    const pkg = JSON.parse(fs.readFileSync(path.join(__dirname, "../package.json"), "utf8"));
    const srv = JSON.parse(fs.readFileSync(path.join(__dirname, "../server.json"), "utf8"));
    assert.equal(SERVER_VERSION, "0.6.0");
    assert.equal(SERVER_VERSION, pkg.version);
    assert.equal(srv.version, pkg.version);
    assert.equal(srv.name, pkg.mcpName);
    assert.equal(srv.packages[0].version, pkg.version);
    assert.ok(srv.description.length > 0 && srv.description.length <= 100);
  });
});
