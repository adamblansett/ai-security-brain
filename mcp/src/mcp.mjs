import readline from "node:readline";
import { callBrainApi } from "./client.mjs";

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
                serverInfo: { name: "ai-security-brain-mcp", version: "0.1.0" },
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
