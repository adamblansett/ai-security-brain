import "@testing-library/jest-dom/vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import App from "../App";

describe("AegisBrain v0.3.0 Control Plane", () => {
  it("renders header, tabs, MSP rollup, vaulted credential form, and SARIF/IAM ingestion", async () => {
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
    expect(screen.getByText(/v0\.3\.0/i)).toBeInTheDocument();
    expect(screen.getByText(/MSP \/ vCISO Cross-Client Rollup/i)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Vault Credential/i })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Load Demo Dataset/i })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Attack-Path Graph/i })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Patch Synthesizer/i })).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: /Posture & Drift/i }));
    expect(screen.getByText(/Native Telemetry Ingestion/i)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /SARIF 2\.1\.0/i })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Cloud IAM Snapshot/i })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Ingest into Knowledge Graph/i })).toBeInTheDocument();
    vi.unstubAllGlobals();
  });
});

