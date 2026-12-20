import { useCallback, useEffect, useState } from "react";
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  FileCode2,
  Lock,
  Network,
  RefreshCw,
  Shield,
  ShieldCheck,
  Terminal,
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
  const [nodes, setNodes] = useState<GraphNode[]>([]);
  const [edges, setEdges] = useState<GraphEdge[]>([]);
  const [investigations, setInvestigations] = useState<Investigation[]>([]);
  const [drifts, setDrifts] = useState<DriftFinding[]>([]);
  const [patches, setPatches] = useState<PatchItem[]>([]);
  const [posture, setPosture] = useState<CompliancePosture | null>(null);
  const [approvals, setApprovals] = useState<ApprovalItem[]>([]);
  const [statusMsg, setStatusMsg] = useState<string>("");

  const loadTenants = useCallback(async () => {
    const res = await fetch("/api/v1/tenants");
    if (!res.ok) return;
    const data: Tenant[] = await res.json();
    setTenants(data);
    if (data.length > 0 && !selectedTenantId) {
      setSelectedTenantId(data[0].id);
    }
  }, [selectedTenantId]);

  const loadTenantData = useCallback(async (tid: string) => {
    if (!tid) return;
    const [ov, gr, inv, dr, pt, co, ap] = await Promise.all([
      fetch(`/api/v1/overview?tenant_id=${tid}`).then((r) => (r.ok ? r.json() : null)),
      fetch(`/api/v1/graph?tenant_id=${tid}`).then((r) => (r.ok ? r.json() : { nodes: [], edges: [] })),
      fetch(`/api/v1/investigations?tenant_id=${tid}`).then((r) => (r.ok ? r.json() : [])),
      fetch(`/api/v1/drift/findings?tenant_id=${tid}`).then((r) => (r.ok ? r.json() : [])),
      fetch(`/api/v1/patches?tenant_id=${tid}`).then((r) => (r.ok ? r.json() : [])),
      fetch(`/api/v1/compliance/posture?tenant_id=${tid}`).then((r) => (r.ok ? r.json() : null)),
      fetch(`/api/v1/approvals?tenant_id=${tid}`).then((r) => (r.ok ? r.json() : [])),
    ]);
    setOverview(ov);
    setNodes(gr.nodes || []);
    setEdges(gr.edges || []);
    setInvestigations(inv);
    setDrifts(dr);
    setPatches(pt);
    setPosture(co);
    setApprovals(ap);
  }, []);

  useEffect(() => {
    void loadTenants();
  }, [loadTenants]);

  useEffect(() => {
    if (selectedTenantId) void loadTenantData(selectedTenantId);
  }, [selectedTenantId, loadTenantData]);

  const handleSeed = async () => {
    setStatusMsg("Seeding multi-edition demo workspaces...");
    const res = await fetch("/api/v1/seed/demo", { method: "POST" });
    if (res.ok) {
      setStatusMsg("Demo workspaces loaded.");
      await loadTenants();
      if (selectedTenantId) await loadTenantData(selectedTenantId);
    }
  };

  const activeTenant = tenants.find((t) => t.id === selectedTenantId);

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
                AI IT Security Brain · Knowledge Graph · Attack-Path Control Plane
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
          </div>
        )}

        {activeTab === "graph" && (
          <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-5">
            <h2 className="text-sm font-semibold text-white">Knowledge Graph Entities ({nodes.length} nodes / {edges.length} edges)</h2>
            <div className="mt-4 grid grid-cols-1 gap-3 md:grid-cols-2 lg:grid-cols-3">
              {nodes.map((n) => (
                <div
                  key={n.id}
                  className={`rounded-lg border p-3 text-xs ${
                    n.crown_jewel
                      ? "border-amber-500/50 bg-amber-950/20"
                      : n.internet_exposed
                        ? "border-rose-500/40 bg-rose-950/20"
                        : "border-slate-800 bg-slate-950/50"
                  }`}
                >
                  <div className="flex items-center justify-between">
                    <span className="uppercase tracking-wider text-slate-400">{n.node_kind}</span>
                    <span className="font-semibold text-white">Risk {n.risk_score}</span>
                  </div>
                  <p className="mt-1 font-medium text-slate-100">{n.label}</p>
                </div>
              ))}
            </div>
          </div>
        )}

        {activeTab === "investigations" && (
          <div className="space-y-4">
            {investigations.map((inv) => (
              <div key={inv.id} className="rounded-xl border border-slate-800 bg-slate-900/60 p-5 space-y-3">
                <div className="flex items-center justify-between">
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
          <div className="space-y-3">
            {drifts.map((d) => (
              <div key={d.id} className="rounded-xl border border-slate-800 bg-slate-900/60 p-4 text-xs">
                <div className="flex items-center justify-between">
                  <span className="font-mono text-amber-300">{d.rule_id} · {d.domain}</span>
                  <span className="uppercase text-rose-300">{d.severity}</span>
                </div>
                <p className="mt-1 text-sm font-medium text-white">{d.title}</p>
                <p className="mt-1 text-slate-400">Controls: {d.control_codes.join(", ")}</p>
              </div>
            ))}
          </div>
        )}

        {activeTab === "patches" && (
          <div className="space-y-4">
            {patches.map((p) => (
              <div key={p.id} className="rounded-xl border border-slate-800 bg-slate-900/60 p-5 space-y-2 text-xs">
                <div className="flex items-center justify-between">
                  <h3 className="text-sm font-semibold text-white">{p.title}</h3>
                  <span className="rounded border border-cyan-700 bg-cyan-950/40 px-2 py-0.5 text-cyan-300">
                    {p.patch_kind} · {p.status}
                  </span>
                </div>
                <pre className="overflow-x-auto rounded-lg bg-slate-950 p-3 font-mono text-[11px] text-emerald-300">
                  {p.unified_diff}
                </pre>
                <p className="text-slate-400">Rollback: {p.rollback_plan}</p>
              </div>
            ))}
          </div>
        )}

        {activeTab === "compliance" && posture && (
          <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
            {posture.frameworks.map((fw) => (
              <div key={fw.framework} className="rounded-xl border border-slate-800 bg-slate-900/60 p-5 text-xs">
                <div className="flex items-center justify-between">
                  <h3 className="text-sm font-semibold text-white">{fw.framework}</h3>
                  <span className="font-bold text-cyan-300">{fw.readiness_pct}%</span>
                </div>
                <p className="mt-1 text-slate-400">
                  {fw.controls_passing}/{fw.controls_total} controls passing
                </p>
                {fw.controls_failing.length > 0 && (
                  <p className="mt-2 text-rose-300">Failing: {fw.controls_failing.join(", ")}</p>
                )}
              </div>
            ))}
          </div>
        )}

        {activeTab === "approvals" && (
          <div className="space-y-3">
            {approvals.map((a) => (
              <div key={a.id} className="flex items-center justify-between rounded-xl border border-slate-800 bg-slate-900/60 p-4 text-xs">
                <div>
                  <p className="font-semibold text-white">{a.summary}</p>
                  <p className="text-slate-400">Requested by {a.requested_by}</p>
                </div>
                <span className="inline-flex items-center gap-1 rounded-full border border-slate-700 px-2.5 py-1 text-slate-200">
                  <CheckCircle2 className="h-3.5 w-3.5 text-emerald-400" />
                  {a.status}
                </span>
              </div>
            ))}
          </div>
        )}
      </main>
    </div>
  );
}
