import fs from "node:fs";
import path from "node:path";
import readline from "node:readline";
import { fileURLToPath } from "node:url";
import { callBrainApi } from "./client.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PKG = JSON.parse(fs.readFileSync(path.join(__dirname, "../package.json"), "utf8"));
export const SERVER_VERSION = PKG.version;

export const TOOLS = [
  {
    name: "query_security_graph",
    description: "Search nodes and semantic context inside the tenant Security Knowledge Graph.",
    inputSchema: {
      type: "object",
      properties: {
        tenant_id: { type: "string" },
        query: { type: "string" },
        limit: { type: "number" },
      },
      required: ["tenant_id", "query"],
    },
  },
  {
    name: "simulate_attack_paths",
    description: "Run deterministic Dijkstra attack-path and choke-point simulation to crown jewels.",
    inputSchema: {
      type: "object",
      properties: {
        tenant_id: { type: "string" },
        entry_node_id: { type: "string" },
        max_hops: { type: "number" },
      },
      required: ["tenant_id"],
    },
  },
  {
    name: "simulate_choke_point_mitigation",
    description:
      "Run counterfactual What-If simulation quantifying exact before-vs-after blast-radius drop if specific edges or nodes are remediated.",
    inputSchema: {
      type: "object",
      properties: {
        tenant_id: { type: "string" },
        remove_edge_ids: { type: "array", items: { type: "string" } },
        harden_node_ids: { type: "array", items: { type: "string" } },
        max_hops: { type: "number" },
      },
      required: ["tenant_id"],
    },
  },
  {
    name: "ingest_sarif_findings",
    description:
      "Ingest a SARIF 2.1.0 report (Trivy, Semgrep, CodeQL, Gitleaks, vibe-audit) into the tenant Security Knowledge Graph.",
    inputSchema: {
      type: "object",
      properties: {
        tenant_id: { type: "string" },
        repo_name: { type: "string" },
        target_external_key: { type: "string" },
        sarif: { type: "object" },
      },
      required: ["tenant_id", "sarif"],
    },
  },
  {
    name: "export_sarif_findings",
    description:
      "Export open AegisBrain drift findings and reachable crown-jewel attack paths as SARIF 2.1.0 JSON for CI / GitHub Code Scanning.",
    inputSchema: {
      type: "object",
      properties: { tenant_id: { type: "string" } },
      required: ["tenant_id"],
    },
  },
  {
    name: "pull_external_collector",
    description:
      "Trigger a read-only external pull collector (github, aws_iam, okta_scim, gcp, or azure) using vaulted credentials or dry-run mode.",
    inputSchema: {
      type: "object",
      properties: {
        tenant_id: { type: "string" },
        provider: { type: "string", enum: ["github", "aws_iam", "okta_scim", "gcp", "azure"] },
        repo_full_name: { type: "string" },
        dry_run: { type: "boolean" },
      },
      required: ["tenant_id", "provider"],
    },
  },
  {
    name: "ingest_siem_alerts",
    description:
      "Normalize Splunk HEC, Elastic ECS, or Microsoft Sentinel SIEM alerts into the Security Knowledge Graph with SHA-256 evidence hashes and PII-safe metadata.",
    inputSchema: {
      type: "object",
      properties: {
        tenant_id: { type: "string" },
        provider: { type: "string", enum: ["splunk_hec", "elastic_ecs", "sentinel"] },
        payload: { type: "object" },
        target_external_key: { type: "string" },
      },
      required: ["tenant_id", "provider", "payload"],
    },
  },
  {
    name: "check_sso_config",
    description:
      "Inspect non-secret Enterprise OIDC (RS256/ES256) and SAML 2.0 SSO configuration and IdP group-to-RBAC mapping.",
    inputSchema: { type: "object", properties: {} },
  },
  {
    name: "investigate_incident",
    description: "Run the 5-agent grounded investigation pipeline citing graph node/edge IDs and hashes.",
    inputSchema: {
      type: "object",
      properties: {
        tenant_id: { type: "string" },
        title: { type: "string" },
        entry_node_id: { type: "string" },
      },
      required: ["tenant_id", "title"],
    },
  },
  {
    name: "generate_remediation_patch",
    description: "Synthesize a dry-run Terraform, SCIM 2.0, GitHub PR, or WAF patch staged behind HTTP 409 HITL approval.",
    inputSchema: {
      type: "object",
      properties: {
        tenant_id: { type: "string" },
        patch_kind: { type: "string", enum: ["terraform_hcl", "scim_bulk", "github_pr", "waf_rule"] },
        title: { type: "string" },
        resource_key: { type: "string" },
      },
      required: ["tenant_id", "patch_kind", "title", "resource_key"],
    },
  },
  {
    name: "check_compliance_blast_radius",
    description: "Evaluate SOC 2 TSC, HIPAA, GDPR, and NIST CSF 2.0 readiness across open drift findings.",
    inputSchema: {
      type: "object",
      properties: { tenant_id: { type: "string" } },
      required: ["tenant_id"],
    },
  },
  {
    name: "verify_audit_chain",
    description: "Verify SHA-256 hash-chain integrity across AegisBrain audit events.",
    inputSchema: { type: "object", properties: {} },
  },
  {
    name: "validate_k8s_admission",
    description:
      "Evaluate a Kubernetes AdmissionReview v1 payload against AegisBrain K8S-001..K8S-006 guardrails (enforce or audit mode).",
    inputSchema: {
      type: "object",
      properties: {
        review: { type: "object" },
        mode: { type: "string", enum: ["enforce", "audit"] },
        tenant_id: { type: "string" },
      },
      required: ["review"],
    },
  },
  {
    name: "list_collector_schedules",
    description: "List scheduled pull-collector daemon jobs and recent execution status.",
    inputSchema: {
      type: "object",
      properties: {
        tenant_id: { type: "string" },
      },
    },
  },
  {
    name: "get_executive_report",
    description: "Fetch the MSP executive security posture report summary as JSON (or CSV/PDF path reference).",
    inputSchema: {
      type: "object",
      properties: {
        tenant_id: { type: "string" },
      },
    },
  },
];

export async function handleToolCall(name, args = {}, caller = callBrainApi) {
  switch (name) {
    case "query_security_graph":
      return caller(
        `/api/v1/graph/search?tenant_id=${encodeURIComponent(args.tenant_id)}&q=${encodeURIComponent(args.query)}&limit=${args.limit || 8}`
      );
    case "simulate_attack_paths":
      return caller("/api/v1/attack-paths/simulate", {
        method: "POST",
        body: {
          tenant_id: args.tenant_id,
          entry_node_id: args.entry_node_id,
          max_hops: args.max_hops || 6,
        },
      });
    case "simulate_choke_point_mitigation":
      return caller("/api/v1/attack-paths/what-if", {
        method: "POST",
        body: {
          tenant_id: args.tenant_id,
          remove_edge_ids: args.remove_edge_ids || [],
          harden_node_ids: args.harden_node_ids || [],
          max_hops: args.max_hops || 6,
        },
      });
    case "ingest_sarif_findings":
      return caller("/api/v1/ingest/sarif", {
        method: "POST",
        body: {
          tenant_id: args.tenant_id,
          repo_name: args.repo_name,
          target_external_key: args.target_external_key,
          sarif: args.sarif,
        },
      });
    case "export_sarif_findings":
      return caller(`/api/v1/export/sarif?tenant_id=${encodeURIComponent(args.tenant_id)}`);
    case "pull_external_collector":
      return caller(`/api/v1/collectors/${encodeURIComponent(args.provider)}/pull`, {
        method: "POST",
        body: {
          tenant_id: args.tenant_id,
          repo_full_name: args.repo_full_name || "",
          dry_run: args.dry_run !== false,
        },
      });
    case "ingest_siem_alerts":
      return caller("/api/v1/ingest/siem", {
        method: "POST",
        body: {
          tenant_id: args.tenant_id,
          provider: args.provider,
          payload: args.payload,
          target_external_key: args.target_external_key,
        },
      });
    case "check_sso_config":
      return caller("/api/v1/auth/sso/config");
    case "investigate_incident":
      return caller("/api/v1/investigations/run", {
        method: "POST",
        body: {
          tenant_id: args.tenant_id,
          title: args.title,
          entry_node_id: args.entry_node_id,
        },
      });
    case "generate_remediation_patch":
      return caller("/api/v1/patches/synthesize", {
        method: "POST",
        body: {
          tenant_id: args.tenant_id,
          patch_kind: args.patch_kind,
          title: args.title,
          resource_key: args.resource_key,
        },
      });
    case "check_compliance_blast_radius":
      return caller(`/api/v1/compliance/posture?tenant_id=${encodeURIComponent(args.tenant_id)}`);
    case "verify_audit_chain":
      return caller("/api/v1/audit/verify");
    case "validate_k8s_admission": {
      const qs = new URLSearchParams({ mode: args.mode || "enforce" });
      if (args.tenant_id) qs.set("tenant_id", args.tenant_id);
      return caller(`/api/v1/admission/validate?${qs.toString()}`, {
        method: "POST",
        body: args.review,
      });
    }
    case "list_collector_schedules": {
      const qs = args.tenant_id ? `?tenant_id=${encodeURIComponent(args.tenant_id)}` : "";
      return caller(`/api/v1/collectors/schedules${qs}`);
    }
    case "get_executive_report": {
      const qs = args.tenant_id ? `?tenant_id=${encodeURIComponent(args.tenant_id)}` : "";
      return caller(`/api/v1/reports/executive.json${qs}`);
    }
    default:
      throw new Error(`Unknown MCP tool: ${name}`);
  }
}

export function createServer() {
  return {
    start() {
      const rl = readline.createInterface({ input: process.stdin });
      rl.on("line", async (line) => {
        if (!line.trim()) return;
        let msg;
        try {
          msg = JSON.parse(line);
        } catch {
          return;
        }
        const write = (payload) => process.stdout.write(`${JSON.stringify(payload)}\n`);
        try {
          if (msg.method === "initialize") {
            write({
              jsonrpc: "2.0",
              id: msg.id,
              result: {
                protocolVersion: "2024-11-05",
                capabilities: { tools: {} },
                serverInfo: { name: "ai-security-brain-mcp", version: SERVER_VERSION },
              },
            });
          } else if (msg.method === "tools/list") {
            write({ jsonrpc: "2.0", id: msg.id, result: { tools: TOOLS } });
          } else if (msg.method === "tools/call") {
            const result = await handleToolCall(msg.params?.name, msg.params?.arguments);
            write({
              jsonrpc: "2.0",
              id: msg.id,
              result: { content: [{ type: "text", text: JSON.stringify(result, null, 2) }] },
            });
          }
        } catch (err) {
          write({
            jsonrpc: "2.0",
            id: msg.id,
            error: { code: -32000, message: err instanceof Error ? err.message : String(err) },
          });
        }
      });
    },
  };
}

