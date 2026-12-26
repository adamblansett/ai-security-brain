import "@testing-library/jest-dom/vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import App from "../App";

describe("AegisBrain v0.4.0 Control Plane", () => {
  it("renders v0.4.0 pull collectors, SSE status, Policy-as-Code, SARIF export, and alert channels", async () => {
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
    expect(screen.getByText(/v0\.4\.0/i)).toBeInTheDocument();
    expect(screen.getByText(/SSE Standby/i)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Pull GitHub Security/i })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Pull AWS IAM\/S3/i })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Pull Okta SCIM 2\.0/i })).toBeInTheDocument();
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
});

