import "@testing-library/jest-dom/vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import App from "../App";

describe("AegisBrain v0.5.0 Control Plane", () => {
  it("renders v0.5.0 pull collectors (incl. GCP & Azure), SSE status, Policy-as-Code, SARIF export, and alert channels", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockImplementation(async (url: string) => {
        if (url.includes("msp-rollup")) {
          return { ok: true, json: async () => ({ tenant_count: 0, clients: [] }) };
        }
        return { ok: true, json: async () => [] };
      })
    );
    render(<App />);
    await waitFor(() => expect(screen.getByText("AegisBrain")).toBeInTheDocument());
    expect(screen.getByText(/v0\.5\.0/i)).toBeInTheDocument();
    expect(screen.getByText(/SSE Standby/i)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Pull GitHub Security/i })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Pull AWS IAM\/S3/i })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Pull Okta SCIM 2\.0/i })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Pull GCP IAM\/GCS/i })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Pull Azure Entra\/Blob/i })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Vault Credential/i })).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: /Posture & Drift/i }));
    expect(screen.getByRole("button", { name: /Export SARIF 2\.1\.0/i })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Save Policy Rule/i })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Ingest into Knowledge Graph/i })).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: /Approvals & Audit/i }));
    expect(screen.getByRole("button", { name: /Save Alert Channel/i })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Test Alert Dispatch/i })).toBeInTheDocument();
    vi.unstubAllGlobals();
  });

  it("clears What-If simulation banner when switching tenants", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockImplementation(async (url: string) => {
        if (url === "/api/v1/tenants") {
          return {
            ok: true,
            json: async () => [
              { id: "t-a", slug: "alpha", name: "Alpha VPC", edition: "enterprise_vpc", llm_egress_policy: "zero_egress" },
              { id: "t-b", slug: "beta", name: "Beta SaaS", edition: "startup_saas", llm_egress_policy: "zero_egress" },
            ],
          };
        }
        if (url.includes("msp-rollup")) {
          return { ok: true, json: async () => ({ tenant_count: 2, clients: [] }) };
        }
        if (url.startsWith("/api/v1/graph")) {
          return {
            ok: true,
            json: async () => ({
              nodes: [
                {
                  id: "n-1",
                  external_key: "role:admin",
                  node_kind: "role",
                  label: "ProdAdminRole",
                  risk_score: 90,
                  crown_jewel: false,
                  internet_exposed: true,
                  attributes: {},
                },
              ],
              edges: [],
            }),
          };
        }
        if (url === "/api/v1/attack-paths/what-if") {
          return {
            ok: true,
            json: async () => ({
              eliminated_paths: 2,
              rerouted_paths: 0,
              blast_radius_reduction_pct: 100,
              peak_score_delta: 88,
              crown_jewels_fully_isolated: true,
              baseline: { paths_found: 2, max_score: 88 },
              projected: { paths_found: 0, max_score: 0 },
            }),
          };
        }
        if (url.startsWith("/api/v1/overview")) {
          return { ok: true, json: async () => null };
        }
        return { ok: true, json: async () => [] };
      })
    );

    render(<App />);
    await waitFor(() => expect(screen.getByDisplayValue(/Alpha VPC/i)).toBeInTheDocument());

    fireEvent.click(screen.getByRole("button", { name: /Attack-Path Graph/i }));
    await waitFor(() => expect(screen.getByText("ProdAdminRole")).toBeInTheDocument());
    fireEvent.click(screen.getByText("ProdAdminRole"));

    const whatIfBtn = await screen.findByRole("button", { name: /What-If Harden Node/i });
    fireEvent.click(whatIfBtn);
    await waitFor(() => expect(screen.getByText(/Crown Jewels Isolated/i)).toBeInTheDocument());

    // Switch tenant from Alpha to Beta -> What-If banner MUST clear immediately
    const tenantSelect = screen.getByDisplayValue(/Alpha VPC/i);
    fireEvent.change(tenantSelect, { target: { value: "t-b" } });
    await waitFor(() => expect(screen.queryByText(/Crown Jewels Isolated/i)).not.toBeInTheDocument());
    vi.unstubAllGlobals();
  });
});

