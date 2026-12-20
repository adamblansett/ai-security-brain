import "@testing-library/jest-dom/vitest";
import { render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import App from "../App";

describe("AegisBrain Control Plane", () => {
  it("renders header, tabs, and demo loader button", () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue({ ok: true, json: async () => [] })
    );
    render(<App />);
    expect(screen.getByText("AegisBrain")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Load Demo Dataset/i })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Attack-Path Graph/i })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Patch Synthesizer/i })).toBeInTheDocument();
    vi.unstubAllGlobals();
  });
});
