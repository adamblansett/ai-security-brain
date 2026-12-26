import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { validateBaseUrl } from "../src/client.mjs";
import { SERVER_VERSION, TOOLS, handleToolCall } from "../src/mcp.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

describe("ai-security-brain-mcp", () => {
  it("exposes all 8 security brain MCP tools", () => {
    const names = TOOLS.map((t) => t.name);
    assert.deepEqual(names, [
      "query_security_graph",
      "simulate_attack_paths",
      "simulate_choke_point_mitigation",
      "ingest_sarif_findings",
      "investigate_incident",
      "generate_remediation_patch",
      "check_compliance_blast_radius",
      "verify_audit_chain",
    ]);
  });

  it("blocks cloud metadata SSRF targets", () => {
    assert.throws(() => validateBaseUrl("http://169.254.169.254/latest/meta-data/"), /metadata/);
    assert.throws(() => validateBaseUrl("http://127.0.0.1:8000", false), /SSRF/);
    assert.equal(validateBaseUrl("http://127.0.0.1:8000/", true), "http://127.0.0.1:8000");
  });

  it("routes tool calls to expected /api/v1 endpoints", async () => {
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
    await handleToolCall("investigate_incident", { tenant_id: "t1", title: "Spike" }, mockCaller);
    await handleToolCall(
      "generate_remediation_patch",
      { tenant_id: "t1", patch_kind: "terraform_hcl", title: "Block S3", resource_key: "bucket-a" },
      mockCaller
    );
    await handleToolCall("check_compliance_blast_radius", { tenant_id: "t1" }, mockCaller);
    await handleToolCall("verify_audit_chain", {}, mockCaller);

    assert.equal(seen.length, 8);
    assert.match(seen[0].path, /\/api\/v1\/graph\/search\?tenant_id=t1/);
    assert.equal(seen[1].path, "/api/v1/attack-paths/simulate");
    assert.equal(seen[2].path, "/api/v1/attack-paths/what-if");
    assert.equal(seen[3].path, "/api/v1/ingest/sarif");
    assert.equal(seen[4].path, "/api/v1/investigations/run");
    assert.equal(seen[5].path, "/api/v1/patches/synthesize");
    assert.equal(seen[6].path, "/api/v1/compliance/posture?tenant_id=t1");
    assert.equal(seen[7].path, "/api/v1/audit/verify");
  });

  it("keeps server.json, package.json, and SERVER_VERSION aligned within registry limits", () => {
    const pkg = JSON.parse(fs.readFileSync(path.join(__dirname, "../package.json"), "utf8"));
    const srv = JSON.parse(fs.readFileSync(path.join(__dirname, "../server.json"), "utf8"));
    assert.equal(SERVER_VERSION, pkg.version);
    assert.equal(srv.version, pkg.version);
    assert.equal(srv.name, pkg.mcpName);
    assert.equal(srv.packages[0].version, pkg.version);
    assert.ok(srv.description.length > 0 && srv.description.length <= 100);
  });
});

