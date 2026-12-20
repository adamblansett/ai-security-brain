import "@testing-library/jest-dom/vitest";
import { render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import App from "../App";

describe("AegisBrain v0.2.0 Control Plane", () => {
  it("renders header, tabs, MSP rollup, and interactive controls", async () => {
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
    expect(screen.getByText(/MSP \/ vCISO Cross-Client Rollup/i)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Load Demo Dataset/i })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Attack-Path Graph/i })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Patch Synthesizer/i })).toBeInTheDocument();
    vi.unstubAllGlobals();
  });
});
