import { useCallback, useEffect, useMemo, useRef, useState } from "react";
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

interface VaultedCredential {
  id: string;
  connector_name: string;
  endpoint_url: string | null;
  token_fingerprint: string;
  vault_encrypted: boolean;
  updated_by: string;
}

interface Overview {
  tenant: Tenant;
  brain_mode: string;
  node_count: number;
  edge_count: number;
  crown_jewel_count: number;
  attack_paths_found: number;
  peak_attack_score: number;
  top_choke_points: Array<{
    kind?: string;
    id?: string;
    label: string;
    paths_disrupted: number;
    blast_radius_reduction_pct: number;
  }>;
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
  choke_points: Array<{
    kind?: string;
    id?: string;
    label: string;
    paths_disrupted: number;
    blast_radius_reduction_pct: number;
  }>;
}

interface WhatIfResult {
  eliminated_paths: number;
  rerouted_paths: number;
  blast_radius_reduction_pct: number;
  peak_score_delta: number;
  crown_jewels_fully_isolated: boolean;
  baseline: { paths_found: number; max_score: number };
  projected: { paths_found: number; max_score: number };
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

const SAMPLE_SARIF = JSON.stringify(
  {
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "Trivy",
            rules: [
              {
                id: "aws-secret-key",
                shortDescription: { text: "Hardcoded AWS secret in CI config" },
                properties: { "security-severity": "9.4", tags: ["secret"] },
              },
            ],
          },
        },
        results: [
          {
            ruleId: "aws-secret-key",
            level: "error",
            message: { text: "Hardcoded AWS secret detected in .github/workflows/deploy.yml" },
            locations: [
              {
                physicalLocation: {
                  artifactLocation: { uri: ".github/workflows/deploy.yml" },
                  region: { startLine: 27 },
                },
              },
            ],
          },
        ],
      },
    ],
  },
  null,
  2
);

const SAMPLE_CLOUD_IAM = JSON.stringify(
  {
    provider: "aws",
    identities: [
      {
        id: "svc-analytics-sync",
        label: "analytics-sync (No MFA)",
        mfa_enabled: false,
        stale_credential: true,
        privileged: true,
        roles: ["analytics-admin"],
      },
    ],
    roles: [
      {
        id: "analytics-admin",
        label: "AnalyticsAdminRole",
        admin: true,
        resources: ["s3-raw-telemetry"],
      },
    ],
    resources: [
      {
        id: "s3-raw-telemetry",
        label: "s3://prod-raw-telemetry-pii",
        resource_type: "s3_bucket",
        public_access: true,
        contains_pii: true,
        crown_jewel: true,
      },
    ],
  },
  null,
  2
);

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
  const [credentials, setCredentials] = useState<VaultedCredential[]>([]);
  const [credConnector, setCredConnector] = useState("ai-soc-analyst");
  const [credEndpoint, setCredEndpoint] = useState("http://127.0.0.1:8001");
  const [credToken, setCredToken] = useState("");
  const [nodes, setNodes] = useState<GraphNode[]>([]);
  const [edges, setEdges] = useState<GraphEdge[]>([]);
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);
  const [simResult, setSimResult] = useState<AttackPathResult | null>(null);
  const [whatIfResult, setWhatIfResult] = useState<WhatIfResult | null>(null);
  const [whatIfTargetLabel, setWhatIfTargetLabel] = useState<string>("");
  const [investigations, setInvestigations] = useState<Investigation[]>([]);
  const [invTitle, setInvTitle] = useState("Investigate Cross-Domain Privilege Escalation");
  const [drifts, setDrifts] = useState<DriftFinding[]>([]);
  const [ingestFormat, setIngestFormat] = useState<"sarif" | "cloud_iam">("sarif");
  const [ingestJson, setIngestJson] = useState<string>(SAMPLE_SARIF);
  const [ingestRepo, setIngestRepo] = useState<string>("acme/payments-api");
  const [patches, setPatches] = useState<PatchItem[]>([]);
  const [posture, setPosture] = useState<CompliancePosture | null>(null);
  const [bundleStatus, setBundleStatus] = useState<string>("");
  const [bundleJson, setBundleJson] = useState<string>("");
  const [approvals, setApprovals] = useState<ApprovalItem[]>([]);
  const [reviewerActor, setReviewerActor] = useState("sec-approver-1");
  const [auditEvents, setAuditEvents] = useState<AuditEventItem[]>([]);
  const [auditVerifyMsg, setAuditVerifyMsg] = useState<string>("");
  const [statusMsg, setStatusMsg] = useState<string>("");
  const [sseConnected, setSseConnected] = useState<boolean>(false);
  const [liveEvents, setLiveEvents] = useState<Array<{ event: string; timestamp: string }>>([]);
  const [policies, setPolicies] = useState<
    Array<{ id: string; rule_id: string; severity: string; title: string; match_kind: string }>
  >([]);
  const [policyRuleId, setPolicyRuleId] = useState("CUSTOM-CROWN-001");
  const [policyTitle, setPolicyTitle] = useState("Crown-jewel store risk >= 90");
  const [policyMatchKind, setPolicyMatchKind] = useState("data_store");
  const [policyCondition, setPolicyCondition] = useState('{"crown_jewel": true, "min_risk_score": 90}');
  const [sarifExportJson, setSarifExportJson] = useState("");
  const [alertChannels, setAlertChannels] = useState<
    Array<{ id: string; name: string; channel_type: string; min_severity: string }>
  >([]);
  const [alertName, setAlertName] = useState("secops-slack");
  const [alertType, setAlertType] = useState("slack");
  const [alertWebhookUrl, setAlertWebhookUrl] = useState("https://hooks.slack.com/services/T000/B000/XXXX");
  const selectedTenantIdRef = useRef<string>(selectedTenantId);
  selectedTenantIdRef.current = selectedTenantId;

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
    const [ov, gr, inv, dr, pt, co, ap, au, cr, po, ac] = await Promise.all([
      fetch(`/api/v1/overview?tenant_id=${tid}`).then((r) => (r.ok ? r.json() : null)),
      fetch(`/api/v1/graph?tenant_id=${tid}`).then((r) => (r.ok ? r.json() : { nodes: [], edges: [] })),
      fetch(`/api/v1/investigations?tenant_id=${tid}`).then((r) => (r.ok ? r.json() : [])),
      fetch(`/api/v1/drift/findings?tenant_id=${tid}`).then((r) => (r.ok ? r.json() : [])),
      fetch(`/api/v1/patches?tenant_id=${tid}`).then((r) => (r.ok ? r.json() : [])),
      fetch(`/api/v1/compliance/posture?tenant_id=${tid}`).then((r) => (r.ok ? r.json() : null)),
      fetch(`/api/v1/approvals?tenant_id=${tid}`).then((r) => (r.ok ? r.json() : [])),
      fetch(`/api/v1/audit/events?tenant_id=${tid}`).then((r) => (r.ok ? r.json() : [])),
      fetch(`/api/v1/connectors/credentials?tenant_id=${tid}`).then((r) => (r.ok ? r.json() : [])),
      fetch(`/api/v1/policies?tenant_id=${tid}`).then((r) => (r.ok ? r.json() : [])),
      fetch(`/api/v1/alerts/channels?tenant_id=${tid}`).then((r) => (r.ok ? r.json() : [])),
    ]);
    if (selectedTenantIdRef.current !== tid) return;
    setOverview(ov);
    setNodes(gr.nodes || []);
    setEdges(gr.edges || []);
    setInvestigations(inv);
    setDrifts(dr);
    setPatches(pt);
    setPosture(co);
    setApprovals(ap);
    setAuditEvents(au);
    setCredentials(Array.isArray(cr) ? cr : []);
    setPolicies(Array.isArray(po) ? po : []);
    setAlertChannels(Array.isArray(ac) ? ac : []);
  }, []);

  useEffect(() => {
    void loadTenants();
  }, [loadTenants]);

  useEffect(() => {
    setSelectedNodeId(null);
    setSimResult(null);
    setWhatIfResult(null);
    setWhatIfTargetLabel("");
    setSarifExportJson("");
    setBundleJson("");
    setBundleStatus("");
    setLiveEvents([]);
    if (selectedTenantId) void loadTenantData(selectedTenantId);
  }, [selectedTenantId, loadTenantData]);

  useEffect(() => {
    if (!selectedTenantId || typeof EventSource === "undefined") {
      setSseConnected(false);
      return;
    }
    const es = new EventSource(`/api/v1/events/stream?tenant_id=${encodeURIComponent(selectedTenantId)}`);
    es.addEventListener("stream.connected", () => setSseConnected(true));
    const track = (evtType: string) => (ev: MessageEvent) => {
      try {
        const parsed = JSON.parse(ev.data);
        setLiveEvents((prev) => [{ event: evtType, timestamp: parsed.timestamp || "" }, ...prev].slice(0, 8));
      } catch {
        setLiveEvents((prev) => [{ event: evtType, timestamp: new Date().toISOString() }, ...prev].slice(0, 8));
      }
    };
    ["drift.scanned", "ingest.sarif", "ingest.cloud_iam", "collector.pulled", "alert.dispatched", "policy.created"].forEach(
      (name) => es.addEventListener(name, track(name))
    );
    es.onerror = () => setSseConnected(false);
    return () => {
      es.close();
      setSseConnected(false);
    };
  }, [selectedTenantId]);

  const handlePullCollector = async (
    provider: "github" | "aws_iam" | "okta_scim" | "gcp" | "azure"
  ) => {
    if (!selectedTenantId) return;
    const res = await fetch(`/api/v1/collectors/${provider}/pull`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ tenant_id: selectedTenantId, repo_full_name: ingestRepo, dry_run: true }),
    });
    const data = await res.json();
    setStatusMsg(
      res.ok
        ? `Pulled ${provider} (${data.mode}): ${data.nodes_upserted ?? 0} nodes, ${data.edges_upserted ?? 0} edges.`
        : `Collector pull error: ${data.detail || res.status}`
    );
    if (res.ok) await refreshAll();
  };

  const handleCreatePolicy = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedTenantId) return;
    let cond: Record<string, unknown>;
    try {
      cond = JSON.parse(policyCondition);
    } catch {
      setStatusMsg("Policy condition must be valid JSON.");
      return;
    }
    const res = await fetch("/api/v1/policies", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        tenant_id: selectedTenantId,
        rule_id: policyRuleId.trim(),
        severity: "critical",
        title: policyTitle.trim(),
        target_type: "node",
        match_kind: policyMatchKind,
        condition: cond,
        control_codes: ["SOC2:CC6.1", "HIPAA:164.312(a)(1)"],
      }),
    });
    const data = await res.json();
    setStatusMsg(res.ok ? `Created custom policy ${data.rule_id}.` : `Policy error: ${data.detail || res.status}`);
    if (res.ok) await refreshAll();
  };

  const handleExportSarif = async () => {
    if (!selectedTenantId) return;
    const requestTenantId = selectedTenantId;
    const res = await fetch(`/api/v1/export/sarif?tenant_id=${requestTenantId}`);
    if (!res.ok) return;
    const data = await res.json();
    if (selectedTenantIdRef.current !== requestTenantId) return;
    setSarifExportJson(JSON.stringify(data, null, 2));
    setStatusMsg(`Exported SARIF 2.1.0 report with ${data.runs?.[0]?.results?.length ?? 0} result(s).`);
  };

  const handleCreateAlertChannel = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedTenantId) return;
    const res = await fetch("/api/v1/alerts/channels", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-dev-actor": reviewerActor,
        "x-dev-role": "sec_approver",
      },
      body: JSON.stringify({
        tenant_id: selectedTenantId,
        name: alertName.trim(),
        channel_type: alertType,
        webhook_url: alertWebhookUrl.trim(),
        min_severity: "high",
      }),
    });
    const data = await res.json();
    setStatusMsg(res.ok ? `Configured ${data.channel_type} alert channel "${data.name}".` : `Alert error: ${data.detail || res.status}`);
    if (res.ok) await refreshAll();
  };

  const handleTestAlertDispatch = async () => {
    if (!selectedTenantId) return;
    const res = await fetch("/api/v1/alerts/dispatch", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        tenant_id: selectedTenantId,
        title: "AegisBrain Test Choke-Point Alert",
        severity: "critical",
        summary: "Dry-run alert verification from Control Plane v0.5.0.",
        dry_run: true,
      }),
    });
    const data = await res.json();
    setStatusMsg(res.ok ? `Dispatched dry-run alert to ${data.delivered_count} channel(s).` : `Dispatch failed: ${res.status}`);
  };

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
        ? `Synced ${name} (probe: ${data.live_probe_status}, auth: ${data.auth_mode}, snapshot: ${String(data.snapshot_sha256).slice(0, 10)})`
        : `Connector sync error: ${data.detail || res.status}`
    );
    if (res.ok) await refreshAll();
  };

  const handleSaveCredential = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedTenantId || credToken.trim().length < 8) {
      setStatusMsg("Select a tenant and enter an API token (>= 8 chars) to vault.");
      return;
    }
    const res = await fetch(`/api/v1/connectors/${credConnector}/credentials`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-dev-actor": reviewerActor,
        "x-dev-role": "sec_approver",
      },
      body: JSON.stringify({
        tenant_id: selectedTenantId,
        api_token: credToken.trim(),
        endpoint_url: credEndpoint.trim() || null,
      }),
    });
    const data = await res.json();
    if (res.ok) {
      setCredToken("");
      setStatusMsg(
        `Vaulted ${data.connector_name} token (fingerprint ${data.token_fingerprint}..., Encrypt-then-MAC).`
      );
      await refreshAll();
    } else {
      setStatusMsg(`Vault error: ${data.detail || res.status}`);
    }
  };

  const handleSimulate = async () => {
    if (!selectedTenantId) return;
    const requestTenantId = selectedTenantId;
    const res = await fetch("/api/v1/attack-paths/simulate", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ tenant_id: requestTenantId, max_hops: 6 }),
    });
    if (res.ok) {
      const data: AttackPathResult = await res.json();
      if (selectedTenantIdRef.current !== requestTenantId) return;
      setSimResult(data);
      setWhatIfResult(null);
      setWhatIfTargetLabel("");
      setStatusMsg(`Simulated ${data.paths_found} attack path(s); peak score ${data.max_score}/100.`);
    }
  };

  const handleWhatIf = async (opts: { nodeId?: string; edgeId?: string; label: string }) => {
    if (!selectedTenantId) return;
    const requestTenantId = selectedTenantId;
    const res = await fetch("/api/v1/attack-paths/what-if", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        tenant_id: requestTenantId,
        harden_node_ids: opts.nodeId ? [opts.nodeId] : [],
        remove_edge_ids: opts.edgeId ? [opts.edgeId] : [],
        max_hops: 6,
      }),
    });
    if (res.ok) {
      const data: WhatIfResult = await res.json();
      if (selectedTenantIdRef.current !== requestTenantId) return;
      setWhatIfResult(data);
      setWhatIfTargetLabel(opts.label);
      setStatusMsg(
        `What-If on "${opts.label}": ${data.baseline.paths_found} -> ${data.projected.paths_found} paths (-${data.blast_radius_reduction_pct}% blast radius, ${data.rerouted_paths} rerouted).`
      );
    }
  };

  const handleNativeIngest = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedTenantId) return;
    let parsed: Record<string, unknown>;
    try {
      parsed = JSON.parse(ingestJson);
    } catch {
      setStatusMsg("Invalid JSON payload for ingestion.");
      return;
    }
    const url = ingestFormat === "sarif" ? "/api/v1/ingest/sarif" : "/api/v1/ingest/cloud-iam";
    const body =
      ingestFormat === "sarif"
        ? { tenant_id: selectedTenantId, repo_name: ingestRepo.trim() || undefined, sarif: parsed }
        : { tenant_id: selectedTenantId, snapshot: parsed };
    const res = await fetch(url, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(body),
    });
    const data = await res.json();
    if (res.ok) {
      setStatusMsg(
        ingestFormat === "sarif"
          ? `Ingested ${data.findings_ingested} SARIF finding(s) (${data.secrets_detected} secret(s), ${data.vulnerabilities_detected} vuln(s)).`
          : `Ingested Cloud IAM (${data.provider}): ${data.nodes_upserted} nodes, ${data.edges_upserted} edges.`
      );
      await refreshAll();
    } else {
      setStatusMsg(`Ingestion error: ${data.detail || res.status}`);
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
                AI IT Security Brain v0.5.0 · Knowledge Graph · Cloud/SIEM · Enterprise SSO Control Plane
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-3">
            <span
              className={`rounded-full border px-2.5 py-1 text-[11px] font-medium ${
                sseConnected
                  ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-300"
                  : "border-slate-700 bg-slate-900 text-slate-400"
              }`}
            >
              {sseConnected ? "SSE Live" : "SSE Standby"}
            </span>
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
              <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
              Load Demo Dataset
            </button>
          </div>
        </div>
        <nav className="mx-auto flex max-w-7xl gap-1 overflow-x-auto px-6 pb-2" aria-label="Control Plane">
          {TABS.map((tab) => {
            const Icon = tab.icon;
            const active = activeTab === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
                aria-current={active ? "page" : undefined}
                onClick={() => setActiveTab(tab.id)}
                className={`inline-flex items-center gap-1.5 whitespace-nowrap rounded-md px-3 py-2 text-xs font-medium transition ${
                  active
                    ? "bg-slate-800 text-cyan-300"
                    : "text-slate-400 hover:bg-slate-900 hover:text-slate-200"
                }`}
              >
                <Icon className="h-3.5 w-3.5" aria-hidden="true" />
                {tab.label}
              </button>
            );
          })}
        </nav>
      </header>

      <main className="mx-auto max-w-7xl px-6 py-8 space-y-6">
        {statusMsg && (
          <div
            role="status"
            aria-live="polite"
            className="rounded-md border border-cyan-800 bg-cyan-950/40 px-4 py-2 text-xs text-cyan-200"
          >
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
                  <div key={cp.label} className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-800 bg-slate-950/60 px-4 py-2.5 text-xs">
                    <span className="font-mono text-slate-200">{cp.label}</span>
                    <div className="flex items-center gap-3">
                      <span className="font-semibold text-emerald-400">
                        -{cp.blast_radius_reduction_pct}% blast radius
                      </span>
                      {cp.id && (
                        <button
                          type="button"
                          onClick={() => {
                            setActiveTab("graph");
                            void handleWhatIf(
                              cp.kind === "node"
                                ? { nodeId: cp.id, label: cp.label }
                                : { edgeId: cp.id, label: cp.label }
                            );
                          }}
                          className="rounded border border-cyan-700/60 bg-cyan-950/40 px-2 py-0.5 text-[11px] font-semibold text-cyan-300 hover:bg-cyan-900/50"
                        >
                          What-If
                        </button>
                      )}
                    </div>
                  </div>
                )) || <p className="text-xs text-slate-400">Click Load Demo Dataset to populate.</p>}
              </div>
            </div>

            <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
              <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-5 space-y-3">
                <h2 className="text-sm font-semibold text-white">MSP / vCISO Cross-Client Rollup</h2>
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-xs">
                    <caption className="sr-only">MSP and vCISO tenant risk rollup</caption>
                    <thead className="text-slate-400 border-b border-slate-800">
                      <tr>
                        <th scope="col" className="py-2">Workspace</th>
                        <th scope="col" className="py-2">Drifts</th>
                        <th scope="col" className="py-2">Approvals</th>
                        <th scope="col" className="py-2">Readiness</th>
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

              <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-5 space-y-4">
                <h2 className="text-sm font-semibold text-white">Mode A Ecosystem Adapters &amp; Vault</h2>
                <div className="space-y-2">
                  {connectors
                    .filter((c) => c.mode === "orchestrator_adapter")
                    .map((c) => {
                      const vaulted = credentials.find((cr) => cr.connector_name === c.name);
                      return (
                        <div key={c.name} className="flex items-center justify-between gap-2 rounded-lg border border-slate-800 bg-slate-950/60 px-3 py-2 text-xs">
                          <div>
                            <div className="flex items-center gap-2">
                              <p className="font-mono text-cyan-300">{c.name}</p>
                              {vaulted && (
                                <span className="rounded bg-emerald-500/20 px-1.5 py-0.5 text-[10px] font-medium text-emerald-300">
                                  vaulted ({vaulted.token_fingerprint.slice(0, 6)}…)
                                </span>
                              )}
                            </div>
                            <p className="text-slate-400">{c.capability}</p>
                          </div>
                          <button
                            type="button"
                            onClick={() => void handleConnectorSync(c.name)}
                            className="rounded border border-slate-700 bg-slate-900 px-2.5 py-1 text-[11px] font-semibold text-slate-200 hover:bg-slate-800"
                          >
                            Sync {c.name}
                          </button>
                        </div>
                      );
                    })}
                </div>

                <form
                  onSubmit={(e) => void handleSaveCredential(e)}
                  aria-labelledby="vault-cred-heading"
                  className="rounded-lg border border-slate-800 bg-slate-950/70 p-3 space-y-2 text-xs"
                >
                  <h3 id="vault-cred-heading" className="font-semibold text-slate-200">
                    Encrypt Connector Token (PBKDF2 + HMAC Vault)
                  </h3>
                  <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                    <div className="flex flex-col gap-1">
                      <label htmlFor="cred-connector" className="text-[11px] text-slate-400">
                        Connector / Pull Collector
                      </label>
                      <select
                        id="cred-connector"
                        name="connector_name"
                        value={credConnector}
                        onChange={(e) => setCredConnector(e.target.value)}
                        className="rounded border border-slate-700 bg-slate-900 px-2 py-1 text-xs text-slate-100"
                      >
                        <option value="ai-soc-analyst">ai-soc-analyst</option>
                        <option value="ai-it-admin">ai-it-admin</option>
                        <option value="ai-compliance-auditor">ai-compliance-auditor</option>
                        <option value="ai-data-governance">ai-data-governance</option>
                        <option value="code-audit">code-audit</option>
                        <option value="github-collector">github-collector</option>
                        <option value="aws-iam-collector">aws-iam-collector</option>
                        <option value="okta-scim-collector">okta-scim-collector</option>
                        <option value="gcp-posture-collector">gcp-posture-collector</option>
                        <option value="azure-posture-collector">azure-posture-collector</option>
                      </select>
                    </div>
                    <div className="flex flex-col gap-1">
                      <label htmlFor="cred-endpoint" className="text-[11px] text-slate-400">
                        Adapter Endpoint URL
                      </label>
                      <input
                        id="cred-endpoint"
                        name="endpoint_url"
                        type="url"
                        value={credEndpoint}
                        onChange={(e) => setCredEndpoint(e.target.value)}
                        autoCorrect="off"
                        autoCapitalize="none"
                        spellCheck={false}
                        className="rounded border border-slate-700 bg-slate-900 px-2 py-1 text-xs text-slate-100"
                      />
                    </div>
                  </div>
                  <div className="flex flex-wrap items-end gap-2">
                    <div className="flex-1 min-w-[180px] flex flex-col gap-1">
                      <label htmlFor="cred-token" className="text-[11px] text-slate-400">
                        API Bearer Token (min 8 chars)
                      </label>
                      <input
                        id="cred-token"
                        name="api_token"
                        type="password"
                        autoComplete="off"
                        minLength={8}
                        required
                        value={credToken}
                        onChange={(e) => setCredToken(e.target.value)}
                        className="rounded border border-slate-700 bg-slate-900 px-2 py-1 text-xs text-slate-100"
                      />
                    </div>
                    <button
                      type="submit"
                      className="rounded-md bg-emerald-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-emerald-500"
                    >
                      Vault Credential
                    </button>
                  </div>
                </form>

                <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-3 space-y-2 text-xs">
                  <h3 className="font-semibold text-slate-200">Read-Only Pull Collectors</h3>
                  <div className="flex flex-wrap gap-2">
                    <button
                      type="button"
                      onClick={() => void handlePullCollector("github")}
                      className="rounded border border-cyan-700/60 bg-cyan-950/40 px-2.5 py-1 font-semibold text-cyan-300 hover:bg-cyan-900/50"
                    >
                      Pull GitHub Security
                    </button>
                    <button
                      type="button"
                      onClick={() => void handlePullCollector("aws_iam")}
                      className="rounded border border-cyan-700/60 bg-cyan-950/40 px-2.5 py-1 font-semibold text-cyan-300 hover:bg-cyan-900/50"
                    >
                      Pull AWS IAM/S3
                    </button>
                    <button
                      type="button"
                      onClick={() => void handlePullCollector("okta_scim")}
                      className="rounded border border-cyan-700/60 bg-cyan-950/40 px-2.5 py-1 font-semibold text-cyan-300 hover:bg-cyan-900/50"
                    >
                      Pull Okta SCIM 2.0
                    </button>
                    <button
                      type="button"
                      onClick={() => void handlePullCollector("gcp")}
                      className="rounded border border-cyan-700/60 bg-cyan-950/40 px-2.5 py-1 font-semibold text-cyan-300 hover:bg-cyan-900/50"
                    >
                      Pull GCP IAM/GCS
                    </button>
                    <button
                      type="button"
                      onClick={() => void handlePullCollector("azure")}
                      className="rounded border border-cyan-700/60 bg-cyan-950/40 px-2.5 py-1 font-semibold text-cyan-300 hover:bg-cyan-900/50"
                    >
                      Pull Azure Entra/Blob
                    </button>
                  </div>
                  {liveEvents.length > 0 && (
                    <div className="pt-2 border-t border-slate-800/80 space-y-1 font-mono text-[11px] text-emerald-300">
                      {liveEvents.slice(0, 3).map((ev, i) => (
                        <p key={`${ev.event}-${i}`}>
                          ● {ev.event} · {ev.timestamp.slice(11, 19)}
                        </p>
                      ))}
                    </div>
                  )}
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
                <Play className="h-3.5 w-3.5" aria-hidden="true" />
                Simulate Attack Paths
              </button>
            </div>

            {whatIfResult && (
              <div className="rounded-xl border border-emerald-700/60 bg-emerald-950/30 p-4 text-xs space-y-2">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <p className="font-semibold text-emerald-200">
                    What-If Mitigation Result — {whatIfTargetLabel}
                  </p>
                  <span className="rounded-full bg-emerald-500/20 px-2.5 py-0.5 font-semibold text-emerald-300">
                    {whatIfResult.crown_jewels_fully_isolated
                      ? "Crown Jewels Isolated (100%)"
                      : `-${whatIfResult.blast_radius_reduction_pct}% Blast Radius`}
                  </span>
                </div>
                <p className="text-slate-300">
                  Paths: {whatIfResult.baseline.paths_found} → {whatIfResult.projected.paths_found} (
                  {whatIfResult.eliminated_paths} eliminated, {whatIfResult.rerouted_paths} rerouted) · Peak
                  Score: {whatIfResult.baseline.max_score} → {whatIfResult.projected.max_score} (Δ -
                  {whatIfResult.peak_score_delta})
                </p>
              </div>
            )}

            <div className="rounded-xl border border-slate-800 bg-slate-950 p-4 overflow-x-auto">
              <svg
                role="img"
                aria-label="Interactive security knowledge graph showing nodes and attack-path edges"
                viewBox="0 0 740 270"
                className="w-full min-w-[600px] h-auto"
              >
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
              <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-cyan-700/50 bg-slate-900/70 p-4 text-xs">
                <div className="space-y-1">
                  <p className="font-mono text-cyan-300">{selectedNode.external_key}</p>
                  <p className="text-sm font-semibold text-white">{selectedNode.label}</p>
                  <p className="text-slate-400">
                    Kind: {selectedNode.node_kind} · Risk: {selectedNode.risk_score}/100 ·
                    Crown Jewel: {String(selectedNode.crown_jewel)} · Exposed: {String(selectedNode.internet_exposed)}
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() =>
                    void handleWhatIf({ nodeId: selectedNode.id, label: selectedNode.label })
                  }
                  className="rounded-md bg-emerald-600 px-3 py-1.5 font-semibold text-white hover:bg-emerald-500"
                >
                  What-If Harden Node
                </button>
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
                <Play className="h-3.5 w-3.5" aria-hidden="true" />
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
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h2 className="text-sm font-semibold text-white">Continuous Posture &amp; Drift Findings</h2>
              <div className="flex flex-wrap gap-2">
                <button
                  type="button"
                  onClick={() => void handleExportSarif()}
                  className="inline-flex items-center gap-1.5 rounded-md border border-cyan-700 bg-cyan-950/40 px-3 py-1.5 text-xs font-semibold text-cyan-300 hover:bg-cyan-900/50"
                >
                  <Download className="h-3.5 w-3.5" aria-hidden="true" />
                  Export SARIF 2.1.0
                </button>
                <button
                  type="button"
                  onClick={handleDriftScan}
                  className="inline-flex items-center gap-1.5 rounded-md bg-amber-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-amber-500"
                >
                  <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
                  Run Drift Scan
                </button>
              </div>
            </div>

            {sarifExportJson && (
              <pre className="max-h-60 overflow-auto rounded-xl border border-slate-800 bg-slate-950 p-3 font-mono text-[11px] text-emerald-300">
                {sarifExportJson}
              </pre>
            )}

            <form
              onSubmit={(e) => void handleCreatePolicy(e)}
              aria-labelledby="custom-policy-heading"
              className="rounded-xl border border-slate-800 bg-slate-900/60 p-4 space-y-3 text-xs"
            >
              <div className="flex items-center justify-between">
                <h3 id="custom-policy-heading" className="text-sm font-semibold text-white">
                  Policy-as-Code Custom Drift Rules ({policies.length} active)
                </h3>
              </div>
              <div className="grid grid-cols-1 gap-2 md:grid-cols-3">
                <div className="flex flex-col gap-1">
                  <label htmlFor="policy-rule-id" className="text-slate-300">Rule ID</label>
                  <input
                    id="policy-rule-id"
                    name="rule_id"
                    type="text"
                    required
                    value={policyRuleId}
                    onChange={(e) => setPolicyRuleId(e.target.value)}
                    className="rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-slate-100"
                  />
                </div>
                <div className="flex flex-col gap-1">
                  <label htmlFor="policy-kind" className="text-slate-300">Target Node Kind</label>
                  <select
                    id="policy-kind"
                    name="match_kind"
                    value={policyMatchKind}
                    onChange={(e) => setPolicyMatchKind(e.target.value)}
                    className="rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-slate-100"
                  >
                    <option value="data_store">data_store</option>
                    <option value="identity">identity</option>
                    <option value="role">role</option>
                    <option value="cloud_resource">cloud_resource</option>
                    <option value="secret">secret</option>
                    <option value="asset">asset</option>
                  </select>
                </div>
                <div className="flex flex-col gap-1">
                  <label htmlFor="policy-title" className="text-slate-300">Rule Title</label>
                  <input
                    id="policy-title"
                    name="title"
                    type="text"
                    required
                    value={policyTitle}
                    onChange={(e) => setPolicyTitle(e.target.value)}
                    className="rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-slate-100"
                  />
                </div>
              </div>
              <div className="flex flex-wrap items-end gap-2">
                <div className="flex-1 min-w-[220px] flex flex-col gap-1">
                  <label htmlFor="policy-cond" className="text-slate-300">Condition JSON</label>
                  <input
                    id="policy-cond"
                    name="condition"
                    type="text"
                    required
                    value={policyCondition}
                    onChange={(e) => setPolicyCondition(e.target.value)}
                    className="rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-[11px] text-emerald-300"
                  />
                </div>
                <button
                  type="submit"
                  className="rounded-md bg-emerald-600 px-3 py-1.5 font-semibold text-white hover:bg-emerald-500"
                >
                  Save Policy Rule
                </button>
              </div>
            </form>

            <form
              onSubmit={(e) => void handleNativeIngest(e)}
              aria-labelledby="native-ingest-heading"
              className="rounded-xl border border-slate-800 bg-slate-900/60 p-4 space-y-3 text-xs"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h3 id="native-ingest-heading" className="text-sm font-semibold text-white">
                  Native Telemetry Ingestion (SARIF 2.1.0 &amp; Cloud IAM)
                </h3>
                <div className="flex gap-2">
                  <button
                    type="button"
                    aria-pressed={ingestFormat === "sarif"}
                    onClick={() => {
                      setIngestFormat("sarif");
                      setIngestJson(SAMPLE_SARIF);
                    }}
                    className={`rounded px-2.5 py-1 font-semibold ${
                      ingestFormat === "sarif"
                        ? "bg-cyan-600 text-white"
                        : "border border-slate-700 bg-slate-950 text-slate-300"
                    }`}
                  >
                    SARIF 2.1.0
                  </button>
                  <button
                    type="button"
                    aria-pressed={ingestFormat === "cloud_iam"}
                    onClick={() => {
                      setIngestFormat("cloud_iam");
                      setIngestJson(SAMPLE_CLOUD_IAM);
                    }}
                    className={`rounded px-2.5 py-1 font-semibold ${
                      ingestFormat === "cloud_iam"
                        ? "bg-cyan-600 text-white"
                        : "border border-slate-700 bg-slate-950 text-slate-300"
                    }`}
                  >
                    Cloud IAM Snapshot
                  </button>
                </div>
              </div>

              {ingestFormat === "sarif" && (
                <div className="flex flex-col gap-1">
                  <label htmlFor="ingest-repo" className="text-slate-300">
                    Repository Name
                  </label>
                  <input
                    id="ingest-repo"
                    name="repo_name"
                    type="text"
                    value={ingestRepo}
                    onChange={(e) => setIngestRepo(e.target.value)}
                    autoCorrect="off"
                    autoCapitalize="none"
                    spellCheck={false}
                    className="rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-slate-100"
                  />
                </div>
              )}

              <div className="flex flex-col gap-1">
                <label htmlFor="ingest-json" className="text-slate-300">
                  {ingestFormat === "sarif" ? "SARIF 2.1.0 JSON Payload" : "Cloud IAM JSON Payload"}
                </label>
                <span id="ingest-help" className="text-[11px] text-slate-400">
                  Upserts nodes/edges into the active tenant graph and records a SHA-256 snapshot.
                </span>
                <textarea
                  id="ingest-json"
                  name="payload"
                  rows={6}
                  required
                  aria-describedby="ingest-help"
                  value={ingestJson}
                  onChange={(e) => setIngestJson(e.target.value)}
                  className="rounded border border-slate-700 bg-slate-950 p-2.5 font-mono text-[11px] text-emerald-300"
                />
              </div>

              <button
                type="submit"
                className="rounded-md bg-cyan-600 px-3 py-1.5 font-semibold text-white hover:bg-cyan-500"
              >
                Ingest into Knowledge Graph
              </button>
            </form>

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

            <form
              onSubmit={(e) => void handleCreateAlertChannel(e)}
              aria-labelledby="alert-channels-heading"
              className="rounded-xl border border-slate-800 bg-slate-900/60 p-5 space-y-3 text-xs"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h3 id="alert-channels-heading" className="text-sm font-semibold text-white">
                  Outbound Alert Channels ({alertChannels.length} configured)
                </h3>
                <button
                  type="button"
                  onClick={() => void handleTestAlertDispatch()}
                  className="rounded-md border border-amber-700 bg-amber-950/40 px-2.5 py-1 font-semibold text-amber-300 hover:bg-amber-900/50"
                >
                  Test Alert Dispatch (Dry-Run)
                </button>
              </div>
              <div className="grid grid-cols-1 gap-2 md:grid-cols-3">
                <div className="flex flex-col gap-1">
                  <label htmlFor="alert-name" className="text-slate-300">Channel Name</label>
                  <input
                    id="alert-name"
                    name="name"
                    type="text"
                    required
                    value={alertName}
                    onChange={(e) => setAlertName(e.target.value)}
                    className="rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-slate-100"
                  />
                </div>
                <div className="flex flex-col gap-1">
                  <label htmlFor="alert-type" className="text-slate-300">Provider</label>
                  <select
                    id="alert-type"
                    name="channel_type"
                    value={alertType}
                    onChange={(e) => setAlertType(e.target.value)}
                    className="rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-slate-100"
                  >
                    <option value="slack">slack</option>
                    <option value="discord">discord</option>
                    <option value="pagerduty">pagerduty</option>
                    <option value="generic_webhook">generic_webhook</option>
                  </select>
                </div>
                <div className="flex flex-col gap-1">
                  <label htmlFor="alert-url" className="text-slate-300">Webhook URL</label>
                  <input
                    id="alert-url"
                    name="webhook_url"
                    type="url"
                    required
                    value={alertWebhookUrl}
                    onChange={(e) => setAlertWebhookUrl(e.target.value)}
                    className="rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-slate-100"
                  />
                </div>
              </div>
              <button
                type="submit"
                className="rounded-md bg-cyan-600 px-3 py-1.5 font-semibold text-white hover:bg-cyan-500"
              >
                Save Alert Channel
              </button>
            </form>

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

      <footer
        role="contentinfo"
        className="border-t border-slate-800 bg-slate-950/80 px-6 py-4 text-[11px] leading-relaxed text-slate-400"
      >
        <div className="mx-auto max-w-7xl">
          <strong className="font-semibold text-slate-300">Important Security &amp; Legal Disclaimer:</strong>{' '}
          AI-assisted security operations aid only—not professional security, financial, or legal advice, nor a guarantee of security or compliance certification. AI can make mistakes; validate all findings, attack paths, and proposed patches with qualified security engineers before production deployment. Provided &ldquo;as is&rdquo; under the MIT License at your own risk with no warranty or liability.
        </div>
      </footer>
    </div>
  );
}
