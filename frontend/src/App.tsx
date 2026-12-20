import { useCallback, useEffect, useMemo, useState } from "react";
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Download,
  FileCode2,
  Lock,
  Network,
  Play,
  RefreshCw,
  Shield,
  ShieldCheck,
  Terminal,
  XCircle,
} from "lucide-react";

type TabId =
  | "overview"
  | "graph"
  | "investigations"
  | "drift"
  | "patches"
  | "compliance"
  | "approvals";

interface Tenant {
  id: string;
  slug: string;
  name: string;
  edition: string;
  llm_egress_policy: string;
}

interface MspRollupItem {
  tenant_id: string;
  slug: string;
  name: string;
  edition: string;
  llm_egress_policy: string;
  open_drifts: number;
  critical_drifts: number;
  pending_approvals: number;
  compliance_readiness_pct: number;
}

interface ConnectorItem {
  name: string;
  mode: string;
  capability: string;
  configured: boolean;
  status: string;
}

interface Overview {
  tenant: Tenant;
  brain_mode: string;
  node_count: number;
  edge_count: number;
  crown_jewel_count: number;
  attack_paths_found: number;
  peak_attack_score: number;
  top_choke_points: Array<{ label: string; paths_disrupted: number; blast_radius_reduction_pct: number }>;
  open_drifts: number;
  staged_patches: number;
  pending_approvals: number;
  compliance_readiness_pct: number;
  audit_chain_valid: boolean;
}

interface GraphNode {
  id: string;
  external_key: string;
  node_kind: string;
  label: string;
  risk_score: number;
  crown_jewel: boolean;
  internet_exposed: boolean;
}

interface GraphEdge {
  id: string;
  source_id: string;
  target_id: string;
  edge_kind: string;
  exploitability: number;
}

interface AttackPathResult {
  paths_found: number;
  max_score: number;
  attack_paths: Array<{
    entry_label: string;
    target_label: string;
    composite_score: number;
    hop_chain: Array<{ edge_id: string; source_id: string; target_id: string }>;
  }>;
  choke_points: Array<{ label: string; paths_disrupted: number; blast_radius_reduction_pct: number }>;
}

interface Investigation {
  id: string;
  title: string;
  severity: string;
  llm_provider_used: string;
  agent_trace: Array<{ agent: string; summary: string }>;
  cited_evidence: { evidence_hash?: string; mitre_techniques?: string[]; compliance_controls?: string[] };
}

interface DriftFinding {
  id: string;
  domain: string;
  rule_id: string;
  severity: string;
  title: string;
  resource_key: string;
  control_codes: string[];
}

interface PatchItem {
  id: string;
  patch_kind: string;
  title: string;
  status: string;
  unified_diff: string;
  rollback_plan: string;
  estimated_risk_reduction_pct: number;
  content_sha256: string;
}

interface CompliancePosture {
  overall_readiness_pct: number;
  frameworks: Array<{
    framework: string;
    controls_passing: number;
    controls_total: number;
    controls_failing: string[];
    readiness_pct: number;
  }>;
}

interface ApprovalItem {
  id: string;
  summary: string;
  status: string;
  requested_by: string;
  decided_by: string | null;
}

interface AuditEventItem {
  seq: number;
  event_type: string;
  actor_id: string;
  entry_hash: string;
}

const TABS: Array<{ id: TabId; label: string; icon: typeof Shield }> = [
  { id: "overview", label: "Overview", icon: Activity },
  { id: "graph", label: "Attack-Path Graph", icon: Network },
  { id: "investigations", label: "Investigations", icon: Terminal },
  { id: "drift", label: "Posture & Drift", icon: AlertTriangle },
  { id: "patches", label: "Patch Synthesizer", icon: FileCode2 },
  { id: "compliance", label: "Compliance", icon: ShieldCheck },
  { id: "approvals", label: "Approvals & Audit", icon: Lock },
];

export default function App() {
  const [activeTab, setActiveTab] = useState<TabId>("overview");
  const [tenants, setTenants] = useState<Tenant[]>([]);
  const [selectedTenantId, setSelectedTenantId] = useState<string>("");
  const [overview, setOverview] = useState<Overview | null>(null);
  const [rollup, setRollup] = useState<MspRollupItem[]>([]);
  const [connectors, setConnectors] = useState<ConnectorItem[]>([]);
  const [nodes, setNodes] = useState<GraphNode[]>([]);
  const [edges, setEdges] = useState<GraphEdge[]>([]);
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);
  const [simResult, setSimResult] = useState<AttackPathResult | null>(null);
  const [investigations, setInvestigations] = useState<Investigation[]>([]);
  const [invTitle, setInvTitle] = useState("Investigate Cross-Domain Privilege Escalation");
  const [drifts, setDrifts] = useState<DriftFinding[]>([]);
  const [patches, setPatches] = useState<PatchItem[]>([]);
  const [posture, setPosture] = useState<CompliancePosture | null>(null);
  const [bundleStatus, setBundleStatus] = useState<string>("");
  const [bundleJson, setBundleJson] = useState<string>("");
  const [approvals, setApprovals] = useState<ApprovalItem[]>([]);
  const [reviewerActor, setReviewerActor] = useState("sec-approver-1");
  const [auditEvents, setAuditEvents] = useState<AuditEventItem[]>([]);
  const [auditVerifyMsg, setAuditVerifyMsg] = useState<string>("");
  const [statusMsg, setStatusMsg] = useState<string>("");

  const loadTenants = useCallback(async () => {
    const [tRes, rRes, cRes] = await Promise.all([
      fetch("/api/v1/tenants"),
      fetch("/api/v1/tenants/msp-rollup"),
      fetch("/api/v1/connectors"),
    ]);
    if (tRes.ok) {
      const data: Tenant[] = await tRes.json();
      setTenants(data);
      if (data.length > 0 && !selectedTenantId) setSelectedTenantId(data[0].id);
    }
    if (rRes.ok) {
      const rData = await rRes.json();
      setRollup(rData.clients || []);
    }
    if (cRes.ok) {
      setConnectors(await cRes.json());
    }
  }, [selectedTenantId]);

  const loadTenantData = useCallback(async (tid: string) => {
    if (!tid) return;
    const [ov, gr, inv, dr, pt, co, ap, au] = await Promise.all([
      fetch(`/api/v1/overview?tenant_id=${tid}`).then((r) => (r.ok ? r.json() : null)),
      fetch(`/api/v1/graph?tenant_id=${tid}`).then((r) => (r.ok ? r.json() : { nodes: [], edges: [] })),
      fetch(`/api/v1/investigations?tenant_id=${tid}`).then((r) => (r.ok ? r.json() : [])),
      fetch(`/api/v1/drift/findings?tenant_id=${tid}`).then((r) => (r.ok ? r.json() : [])),
      fetch(`/api/v1/patches?tenant_id=${tid}`).then((r) => (r.ok ? r.json() : [])),
      fetch(`/api/v1/compliance/posture?tenant_id=${tid}`).then((r) => (r.ok ? r.json() : null)),
      fetch(`/api/v1/approvals?tenant_id=${tid}`).then((r) => (r.ok ? r.json() : [])),
      fetch(`/api/v1/audit/events?tenant_id=${tid}`).then((r) => (r.ok ? r.json() : [])),
    ]);
    setOverview(ov);
    setNodes(gr.nodes || []);
    setEdges(gr.edges || []);
    setInvestigations(inv);
    setDrifts(dr);
    setPatches(pt);
    setPosture(co);
    setApprovals(ap);
    setAuditEvents(au);
  }, []);

  useEffect(() => {
    void loadTenants();
  }, [loadTenants]);

  useEffect(() => {
    if (selectedTenantId) void loadTenantData(selectedTenantId);
  }, [selectedTenantId, loadTenantData]);

  const refreshAll = async () => {
    await loadTenants();
    if (selectedTenantId) await loadTenantData(selectedTenantId);
  };

  const handleSeed = async () => {
    setStatusMsg("Seeding multi-edition demo workspaces...");
    const res = await fetch("/api/v1/seed/demo", { method: "POST" });
    setStatusMsg(res.ok ? "Demo workspaces loaded." : `Seed failed: HTTP ${res.status}`);
    if (res.ok) await refreshAll();
  };

  const handleConnectorSync = async (name: string) => {
    if (!selectedTenantId) return;
    const res = await fetch(`/api/v1/connectors/${name}/sync`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ tenant_id: selectedTenantId, dry_run: true }),
    });
    const data = await res.json();
    setStatusMsg(
      res.ok
        ? `Synced ${name} (probe: ${data.live_probe_status}, snapshot: ${String(data.snapshot_sha256).slice(0, 10)})`
        : `Connector sync error: ${data.detail || res.status}`
    );
    if (res.ok) await refreshAll();
  };

  const handleSimulate = async () => {
    if (!selectedTenantId) return;
    const res = await fetch("/api/v1/attack-paths/simulate", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ tenant_id: selectedTenantId, max_hops: 6 }),
    });
    if (res.ok) {
      const data: AttackPathResult = await res.json();
      setSimResult(data);
      setStatusMsg(`Simulated ${data.paths_found} attack path(s); peak score ${data.max_score}/100.`);
    }
  };

  const handleRunInvestigation = async () => {
    if (!selectedTenantId || !invTitle.trim()) return;
    const res = await fetch("/api/v1/investigations/run", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ tenant_id: selectedTenantId, title: invTitle.trim() }),
    });
    setStatusMsg(
      res.ok ? "Completed 5-agent grounded investigation." : `Investigation failed: HTTP ${res.status}`
    );
    if (res.ok) await refreshAll();
  };

  const handleDriftScan = async () => {
    if (!selectedTenantId) return;
    const res = await fetch("/api/v1/drift/scan", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ tenant_id: selectedTenantId }),
    });
    const data = await res.json();
    setStatusMsg(res.ok ? `Drift scan found ${data.findings_count} finding(s).` : `Scan error: ${res.status}`);
    if (res.ok) await refreshAll();
  };

  const handleSynthesizePatch = async (finding: DriftFinding) => {
    if (!selectedTenantId) return;
    const kind =
      finding.domain === "saas_scim"
        ? "scim_bulk"
        : finding.domain === "github_ci"
          ? "github_pr"
          : "terraform_hcl";
    const res = await fetch("/api/v1/patches/synthesize", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        tenant_id: selectedTenantId,
        patch_kind: kind,
        title: `Remediate ${finding.rule_id}: ${finding.title}`,
        resource_key: finding.resource_key,
        rule_id: finding.rule_id,
        drift_finding_id: finding.id,
      }),
    });
    setStatusMsg(
      res.ok
        ? `Staged ${kind} dry-run patch awaiting HTTP 409 HITL approval.`
        : `Patch synthesis error: HTTP ${res.status}`
    );
    if (res.ok) {
      await refreshAll();
      setActiveTab("patches");
    }
  };

  const handleDispatchPatch = async (patchId: string) => {
    const res = await fetch(`/api/v1/patches/${patchId}/dispatch`, {
      method: "POST",
      headers: { "x-dev-actor": reviewerActor, "x-dev-role": "sec_approver" },
    });
    const data = await res.json();
    setStatusMsg(
      res.ok
        ? `Dispatched patch in ${data.execution_mode} mode.`
        : `HTTP ${res.status}: ${data.detail || "Approval required."}`
    );
    if (res.ok) await refreshAll();
  };

  const handleCompileBundle = async () => {
    if (!selectedTenantId) return;
    const bRes = await fetch(`/api/v1/compliance/evidence-bundle?tenant_id=${selectedTenantId}`, {
      method: "POST",
    });
    if (!bRes.ok) return;
    const bundle = await bRes.json();
    const vRes = await fetch("/api/v1/compliance/evidence-bundle/verify", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ bundle }),
    });
    const vData = await vRes.json();
    setBundleJson(JSON.stringify(bundle, null, 2));
    setBundleStatus(
      vData.valid
        ? `Signed HMAC-SHA256 bundle verified (digest ${String(bundle.payload_sha256).slice(0, 12)}...).`
        : "Signature verification FAILED."
    );
  };

  const handleDecision = async (approvalId: string, decision: "approved" | "rejected") => {
    const res = await fetch(`/api/v1/approvals/${approvalId}/decide`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-dev-actor": reviewerActor,
        "x-dev-role": "sec_approver",
      },
      body: JSON.stringify({ decision, note: `Reviewed via Control Plane by ${reviewerActor}` }),
    });
    const data = await res.json();
    setStatusMsg(
      res.ok
        ? `Approval marked ${data.status} by ${data.decided_by}.`
        : `HTTP ${res.status}: ${data.detail || "Decision blocked."}`
    );
    if (res.ok) await refreshAll();
  };

  const handleVerifyAudit = async () => {
    const res = await fetch("/api/v1/audit/verify");
    if (!res.ok) return;
    const data = await res.json();
    setAuditVerifyMsg(
      data.valid
        ? `SHA-256 chain VALID (${data.checked_count} entries, head ${String(data.head_hash).slice(0, 12)}...).`
        : `TAMPER DETECTED at seq #${data.broken_at_seq}: ${data.reason}`
    );
  };

  const activeTenant = tenants.find((t) => t.id === selectedTenantId);
  const selectedNode = nodes.find((n) => n.id === selectedNodeId) || null;

  const positionedNodes = useMemo(() => {
    const colOf = (n: GraphNode) => {
      if (n.crown_jewel || n.node_kind === "data_store") return 3;
      if (n.node_kind === "role" || n.node_kind === "cloud_resource" || n.node_kind === "control") return 2;
      if (n.node_kind === "identity" || n.node_kind === "secret") return 1;
      return 0;
    };
    const buckets: Record<number, GraphNode[]> = { 0: [], 1: [], 2: [], 3: [] };
    nodes.forEach((n) => buckets[colOf(n)].push(n));
    const map: Record<string, { x: number; y: number; node: GraphNode }> = {};
    [0, 1, 2, 3].forEach((col) => {
      const list = buckets[col];
      list.forEach((node, idx) => {
        const y = list.length === 1 ? 130 : 48 + (idx * 170) / Math.max(1, list.length - 1);
        map[node.id] = { x: 90 + col * 185, y, node };
      });
    });
    return map;
  }, [nodes]);

  const highlightedEdgeIds = useMemo(() => {
    const set = new Set<string>();
    simResult?.attack_paths.forEach((p) => p.hop_chain.forEach((h) => set.add(h.edge_id)));
    return set;
  }, [simResult]);

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100">
      <header className="border-b border-slate-800 bg-slate-900/70 backdrop-blur">
        <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-4 px-6 py-4">
          <div className="flex items-center gap-3">
            <div className="rounded-lg border border-cyan-500/40 bg-cyan-500/10 p-2 text-cyan-400">
              <Shield className="h-6 w-6" />
            </div>
            <div>
              <h1 className="text-lg font-bold tracking-tight text-white">AegisBrain</h1>
              <p className="text-xs text-slate-400">
                AI IT Security Brain v0.2.0 · Knowledge Graph · Attack-Path Control Plane
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-3">
            {tenants.length > 0 && (
              <select
                aria-label="Active workspace tenant"
                value={selectedTenantId}
                onChange={(e) => setSelectedTenantId(e.target.value)}
                className="rounded-md border border-slate-700 bg-slate-900 px-3 py-1.5 text-sm text-slate-100"
              >
                {tenants.map((t) => (
                  <option key={t.id} value={t.id}>
                    {t.name}
                  </option>
                ))}
              </select>
            )}
            {activeTenant && (
              <span className="rounded-full border border-emerald-500/40 bg-emerald-500/10 px-2.5 py-1 text-xs font-medium text-emerald-300">
                {activeTenant.llm_egress_policy}
              </span>
            )}
            <button
              type="button"
              onClick={handleSeed}
              className="inline-flex items-center gap-1.5 rounded-md bg-cyan-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-cyan-500"
            >
              <RefreshCw className="h-3.5 w-3.5" />
              Load Demo Dataset
            </button>
          </div>
        </div>
        <nav className="mx-auto flex max-w-7xl gap-1 overflow-x-auto px-6 pb-2" aria-label="Control Plane Tabs">
          {TABS.map((tab) => {
            const Icon = tab.icon;
            const active = activeTab === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
                onClick={() => setActiveTab(tab.id)}
                className={`inline-flex items-center gap-1.5 whitespace-nowrap rounded-md px-3 py-2 text-xs font-medium transition ${
                  active
                    ? "bg-slate-800 text-cyan-300"
                    : "text-slate-400 hover:bg-slate-900 hover:text-slate-200"
                }`}
              >
                <Icon className="h-3.5 w-3.5" />
                {tab.label}
              </button>
            );
          })}
        </nav>
      </header>

      <main className="mx-auto max-w-7xl px-6 py-8 space-y-6">
        {statusMsg && (
          <div className="rounded-md border border-cyan-800 bg-cyan-950/40 px-4 py-2 text-xs text-cyan-200">
            {statusMsg}
          </div>
        )}

        {activeTab === "overview" && (
          <div className="space-y-6">
            <div className="grid grid-cols-2 gap-4 md:grid-cols-4">
              {[
                { label: "Peak Attack Score", value: overview ? `${overview.peak_attack_score}/100` : "—" },
                { label: "Attack Paths", value: overview ? String(overview.attack_paths_found) : "—" },
                { label: "Compliance Readiness", value: overview ? `${overview.compliance_readiness_pct}%` : "—" },
                { label: "Pending HITL Approvals", value: overview ? String(overview.pending_approvals) : "—" },
              ].map((stat) => (
                <div key={stat.label} className="rounded-xl border border-slate-800 bg-slate-900/60 p-5">
                  <p className="text-xs text-slate-400">{stat.label}</p>
                  <p className="mt-1 text-2xl font-bold text-white">{stat.value}</p>
                </div>
              ))}
            </div>

            <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-5">
              <h2 className="text-sm font-semibold text-white">Top Blast-Radius Choke Points</h2>
              <div className="mt-3 space-y-2">
                {overview?.top_choke_points?.map((cp) => (
                  <div key={cp.label} className="flex items-center justify-between rounded-lg border border-slate-800 bg-slate-950/60 px-4 py-2.5 text-xs">
                    <span className="font-mono text-slate-200">{cp.label}</span>
                    <span className="font-semibold text-emerald-400">
                      -{cp.blast_radius_reduction_pct}% blast radius
                    </span>
                  </div>
                )) || <p className="text-xs text-slate-400">Click Load Demo Dataset to populate.</p>}
              </div>
            </div>

            <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
              <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-5 space-y-3">
                <h2 className="text-sm font-semibold text-white">MSP / vCISO Cross-Client Rollup</h2>
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-xs">
                    <thead className="text-slate-400 border-b border-slate-800">
                      <tr>
                        <th className="py-2">Workspace</th>
                        <th className="py-2">Drifts</th>
                        <th className="py-2">Approvals</th>
                        <th className="py-2">Readiness</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/60">
                      {rollup.map((item) => (
                        <tr key={item.tenant_id}>
                          <td className="py-2 font-medium text-slate-200">{item.name}</td>
                          <td className="py-2 text-amber-300">{item.open_drifts} ({item.critical_drifts} crit)</td>
                          <td className="py-2">{item.pending_approvals}</td>
                          <td className="py-2 text-cyan-300">{item.compliance_readiness_pct}%</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>

              <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-5 space-y-3">
                <h2 className="text-sm font-semibold text-white">Mode A Ecosystem Adapters</h2>
                <div className="space-y-2">
                  {connectors
                    .filter((c) => c.mode === "orchestrator_adapter")
                    .map((c) => (
                      <div key={c.name} className="flex items-center justify-between rounded-lg border border-slate-800 bg-slate-950/60 px-3 py-2 text-xs">
                        <div>
                          <p className="font-mono text-cyan-300">{c.name}</p>
                          <p className="text-slate-400">{c.capability}</p>
                        </div>
                        <button
                          type="button"
                          onClick={() => void handleConnectorSync(c.name)}
                          className="rounded border border-slate-700 bg-slate-900 px-2.5 py-1 text-[11px] font-semibold text-slate-200 hover:bg-slate-800"
                        >
                          Sync
                        </button>
                      </div>
                    ))}
                </div>
              </div>
            </div>
          </div>
        )}

        {activeTab === "graph" && (
          <div className="space-y-5">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <h2 className="text-sm font-semibold text-white">
                Interactive Knowledge Graph ({nodes.length} nodes / {edges.length} edges)
              </h2>
              <button
                type="button"
                onClick={handleSimulate}
                className="inline-flex items-center gap-1.5 rounded-md bg-cyan-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-cyan-500"
              >
                <Play className="h-3.5 w-3.5" />
                Simulate Attack Paths
              </button>
            </div>

            <div className="rounded-xl border border-slate-800 bg-slate-950 p-4 overflow-x-auto">
              <svg viewBox="0 0 740 270" className="w-full min-w-[600px] h-auto">
                {edges.map((e) => {
                  const s = positionedNodes[e.source_id];
                  const t = positionedNodes[e.target_id];
                  if (!s || !t) return null;
                  const hot = highlightedEdgeIds.has(e.id);
                  return (
                    <line
                      key={e.id}
                      x1={s.x}
                      y1={s.y}
                      x2={t.x}
                      y2={t.y}
                      stroke={hot ? "#f43f5e" : "#334155"}
                      strokeWidth={hot ? 3 : 1.5}
                    />
                  );
                })}
                {Object.values(positionedNodes).map(({ x, y, node }) => (
                  <g
                    key={node.id}
                    onClick={() => setSelectedNodeId(node.id)}
                    className="cursor-pointer"
                  >
                    <rect
                      x={x - 66}
                      y={y - 20}
                      width="132"
                      height="40"
                      rx="8"
                      fill={node.crown_jewel ? "#1e1b4b" : "#0f172a"}
                      stroke={
                        selectedNodeId === node.id
                          ? "#22d3ee"
                          : node.crown_jewel
                            ? "#f59e0b"
                            : node.internet_exposed
                              ? "#f43f5e"
                              : "#475569"
                      }
                      strokeWidth={selectedNodeId === node.id ? 2.5 : 1.5}
                    />
                    <text x={x} y={y - 3} textAnchor="middle" fill="#f8fafc" fontSize="9.5" fontWeight="600">
                      {node.label.slice(0, 20)}
                    </text>
                    <text x={x} y={y + 11} textAnchor="middle" fill="#94a3b8" fontSize="8">
                      {node.node_kind} · {node.risk_score}
                    </text>
                  </g>
                ))}
              </svg>
            </div>

            {selectedNode && (
              <div className="rounded-xl border border-cyan-700/50 bg-slate-900/70 p-4 text-xs space-y-1">
                <p className="font-mono text-cyan-300">{selectedNode.external_key}</p>
                <p className="text-sm font-semibold text-white">{selectedNode.label}</p>
                <p className="text-slate-400">
                  Kind: {selectedNode.node_kind} · Risk: {selectedNode.risk_score}/100 ·
                  Crown Jewel: {String(selectedNode.crown_jewel)} · Exposed: {String(selectedNode.internet_exposed)}
                </p>
              </div>
            )}
          </div>
        )}

        {activeTab === "investigations" && (
          <div className="space-y-4">
            <div className="flex flex-wrap gap-2 rounded-xl border border-slate-800 bg-slate-900/60 p-4">
              <input
                type="text"
                value={invTitle}
                onChange={(e) => setInvTitle(e.target.value)}
                aria-label="Investigation title"
                className="flex-1 min-w-[220px] rounded-md border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-slate-100"
              />
              <button
                type="button"
                onClick={handleRunInvestigation}
                className="inline-flex items-center gap-1.5 rounded-md bg-cyan-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-cyan-500"
              >
                <Play className="h-3.5 w-3.5" />
                Run 5-Agent Investigation
              </button>
            </div>

            {investigations.map((inv) => (
              <div key={inv.id} className="rounded-xl border border-slate-800 bg-slate-900/60 p-5 space-y-3">
                <div className="flex items-center justify-between gap-2">
                  <h2 className="text-sm font-semibold text-white">{inv.title}</h2>
                  <span className="rounded bg-rose-500/20 px-2 py-0.5 text-xs uppercase text-rose-300">
                    {inv.severity} · {inv.llm_provider_used}
                  </span>
                </div>
                <div className="space-y-2">
                  {inv.agent_trace.map((step) => (
                    <div key={step.agent} className="rounded-lg border border-slate-800 bg-slate-950/60 p-3 text-xs">
                      <span className="font-semibold text-cyan-400">{step.agent}</span>
                      <p className="mt-1 text-slate-300">{step.summary}</p>
                    </div>
                  ))}
                </div>
              </div>
            ))}
          </div>
        )}

        {activeTab === "drift" && (
          <div className="space-y-4">
            <div className="flex items-center justify-between">
              <h2 className="text-sm font-semibold text-white">Continuous Posture &amp; Drift Findings</h2>
              <button
                type="button"
                onClick={handleDriftScan}
                className="inline-flex items-center gap-1.5 rounded-md bg-amber-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-amber-500"
              >
                <RefreshCw className="h-3.5 w-3.5" />
                Run Drift Scan
              </button>
            </div>
            {drifts.map((d) => (
              <div key={d.id} className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-800 bg-slate-900/60 p-4 text-xs">
                <div>
                  <span className="font-mono text-amber-300">{d.rule_id} · {d.domain} · {d.severity}</span>
                  <p className="mt-1 text-sm font-medium text-white">{d.title}</p>
                  <p className="mt-1 text-slate-400">Controls: {d.control_codes.join(", ")}</p>
                </div>
                <button
                  type="button"
                  onClick={() => void handleSynthesizePatch(d)}
                  className="rounded-md border border-cyan-700 bg-cyan-950/40 px-3 py-1.5 font-semibold text-cyan-300 hover:bg-cyan-900/50"
                >
                  Synthesize Patch
                </button>
              </div>
            ))}
          </div>
        )}

        {activeTab === "patches" && (
          <div className="space-y-4">
            {patches.map((p) => (
              <div key={p.id} className="rounded-xl border border-slate-800 bg-slate-900/60 p-5 space-y-2 text-xs">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <h3 className="text-sm font-semibold text-white">{p.title}</h3>
                  <div className="flex items-center gap-2">
                    <span className="rounded border border-cyan-700 bg-cyan-950/40 px-2 py-0.5 text-cyan-300">
                      {p.patch_kind} · {p.status}
                    </span>
                    <button
                      type="button"
                      onClick={() => void handleDispatchPatch(p.id)}
                      className="rounded-md bg-emerald-600 px-2.5 py-1 font-semibold text-white hover:bg-emerald-500"
                    >
                      Dispatch Patch (Dry-Run)
                    </button>
                  </div>
                </div>
                <pre className="overflow-x-auto rounded-lg bg-slate-950 p-3 font-mono text-[11px] text-emerald-300">
                  {p.unified_diff}
                </pre>
                <p className="text-slate-400">Rollback: {p.rollback_plan}</p>
              </div>
            ))}
          </div>
        )}

        {activeTab === "compliance" && (
          <div className="space-y-5">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <h2 className="text-sm font-semibold text-white">Compliance Posture &amp; Signed Evidence</h2>
              <button
                type="button"
                onClick={handleCompileBundle}
                className="inline-flex items-center gap-1.5 rounded-md bg-cyan-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-cyan-500"
              >
                <Download className="h-3.5 w-3.5" />
                Compile &amp; Verify Signed Evidence Bundle
              </button>
            </div>
            {bundleStatus && (
              <div className="rounded-md border border-emerald-700/50 bg-emerald-950/30 px-4 py-2 text-xs text-emerald-200">
                {bundleStatus}
              </div>
            )}
            {posture && (
              <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
                {posture.frameworks.map((fw) => (
                  <div key={fw.framework} className="rounded-xl border border-slate-800 bg-slate-900/60 p-5 text-xs space-y-2">
                    <div className="flex items-center justify-between">
                      <h3 className="text-sm font-semibold text-white">{fw.framework}</h3>
                      <span className="font-bold text-cyan-300">{fw.readiness_pct}%</span>
                    </div>
                    <div className="h-2 w-full rounded-full bg-slate-800 overflow-hidden">
                      <div className="h-full bg-cyan-500" style={{ width: `${fw.readiness_pct}%` }} />
                    </div>
                    <p className="text-slate-400">
                      {fw.controls_passing}/{fw.controls_total} controls passing
                    </p>
                    {fw.controls_failing.length > 0 && (
                      <p className="text-rose-300">Failing: {fw.controls_failing.join(", ")}</p>
                    )}
                  </div>
                ))}
              </div>
            )}
            {bundleJson && (
              <pre className="overflow-x-auto rounded-xl border border-slate-800 bg-slate-950 p-4 font-mono text-[11px] text-emerald-300">
                {bundleJson}
              </pre>
            )}
          </div>
        )}

        {activeTab === "approvals" && (
          <div className="space-y-6">
            <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-800 bg-slate-900/60 p-4 text-xs">
              <label className="flex items-center gap-2 text-slate-300">
                Reviewer actor (SoD):
                <input
                  type="text"
                  value={reviewerActor}
                  onChange={(e) => setReviewerActor(e.target.value)}
                  className="rounded border border-slate-700 bg-slate-950 px-2.5 py-1 text-slate-100"
                />
              </label>
              <button
                type="button"
                onClick={handleVerifyAudit}
                className="inline-flex items-center gap-1.5 rounded-md bg-emerald-600 px-3 py-1.5 font-semibold text-white hover:bg-emerald-500"
              >
                <CheckCircle2 className="h-3.5 w-3.5" />
                Verify SHA-256 Audit Chain
              </button>
            </div>
            {auditVerifyMsg && (
              <div className="rounded-md border border-emerald-700/50 bg-emerald-950/30 px-4 py-2 text-xs text-emerald-200">
                {auditVerifyMsg}
              </div>
            )}

            <div className="space-y-3">
              {approvals.map((a) => (
                <div key={a.id} className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-800 bg-slate-900/60 p-4 text-xs">
                  <div>
                    <p className="font-semibold text-white">{a.summary}</p>
                    <p className="text-slate-400">
                      Requested by {a.requested_by} · Status: {a.status}
                    </p>
                  </div>
                  {a.status === "pending" && (
                    <div className="flex gap-2">
                      <button
                        type="button"
                        onClick={() => void handleDecision(a.id, "approved")}
                        className="inline-flex items-center gap-1 rounded-md bg-emerald-600 px-2.5 py-1 font-semibold text-white hover:bg-emerald-500"
                      >
                        <CheckCircle2 className="h-3.5 w-3.5" />
                        Approve
                      </button>
                      <button
                        type="button"
                        onClick={() => void handleDecision(a.id, "rejected")}
                        className="inline-flex items-center gap-1 rounded-md bg-rose-600 px-2.5 py-1 font-semibold text-white hover:bg-rose-500"
                      >
                        <XCircle className="h-3.5 w-3.5" />
                        Reject
                      </button>
                    </div>
                  )}
                </div>
              ))}
            </div>

            <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-5">
              <h3 className="text-sm font-semibold text-white mb-2">Recent Hash-Chained Audit Events</h3>
              <div className="space-y-1 font-mono text-[11px] text-slate-300">
                {auditEvents.slice(0, 10).map((ev) => (
                  <div key={ev.seq} className="flex justify-between gap-4 border-b border-slate-800/60 py-1">
                    <span>#{ev.seq} · {ev.event_type} · {ev.actor_id}</span>
                    <span className="text-emerald-400">{ev.entry_hash.slice(0, 16)}…</span>
                  </div>
                ))}
              </div>
            </div>
          </div>
        )}
      </main>
    </div>
  );
}
