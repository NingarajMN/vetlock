import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { App } from "./App";

const mockOverviewEmpty = {
  has_scans: false,
  discovered_clients_count: 0,
  mcp_server_count: { total: 0, stdio: 0, http: 0 },
  installed_skills_count: 0,
  findings_by_severity: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
  policy_compliance: {
    configured: false,
    policy_path: null,
    source: "none",
    status: "unknown",
    violation_count: null,
    checked_at: null,
  },
  recent_changes: [],
  last_successful_scan_at: null,
  last_scan_id: null,
  scan_completeness: { complete: null, coverage: null, error_count: 0, failure_codes: [] },
  guard_summary: { installed_clients: [], managed_clients: [], mdm_active: false, errors: 0 },
  scan_running: false,
};

describe("VetLock Local Dashboard UI", () => {
  const seenUrls: string[] = [];
  const seenTokens: Array<string | null> = [];

  beforeEach(() => {
    seenUrls.length = 0;
    seenTokens.length = 0;
    document.head.innerHTML = '<meta name="vetlock-token" content="unit-test-token" />';
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = String(input);
        seenUrls.push(url);
        const headers = new Headers(init?.headers);
        seenTokens.push(headers.get("X-VetLock-Token"));

        if (url.startsWith("/api/v1/health")) {
          return new Response(
            JSON.stringify({
              status: "ok",
              vetlock_version: "1.3.0",
              offline_mode: true,
              telemetry_enabled: false,
              live_connect_enabled: false,
            }),
          );
        }
        if (url.startsWith("/api/v1/overview")) {
          return new Response(JSON.stringify(mockOverviewEmpty));
        }
        if (url.startsWith("/api/v1/findings/1")) {
          return new Response(
            JSON.stringify({
              id: 1,
              scan_id: 1,
              rule_id: "VL102",
              severity: "critical",
              severity_rank: 4,
              target_key: "cursor:demo",
              tool: "read_file",
              source: "/tmp/mcp.json",
              message: "Instruction override detected",
              evidence: "ignore previous instructions",
              fingerprint: "abcdef0123456789",
              rule: {
                rule_id: "VL102",
                name: "InstructionOverride",
                shortDescription: "Prompt injection",
                remediation: "Remove untrusted prompt override text.",
              },
            }),
          );
        }
        if (url.startsWith("/api/v1/findings")) {
          return new Response(
            JSON.stringify({
              scan_id: 1,
              total: 1,
              limit: 200,
              offset: 0,
              items: [
                {
                  id: 1,
                  scan_id: 1,
                  rule_id: "VL102",
                  severity: "critical",
                  severity_rank: 4,
                  target_key: "cursor:demo",
                  tool: "read_file",
                  source: "/tmp/mcp.json",
                  message: "Instruction override detected",
                  evidence: "ignore previous instructions",
                  fingerprint: "abcdef0123456789",
                },
              ],
            }),
          );
        }
        return new Response(JSON.stringify({ items: [], total: 0, limit: 50, offset: 0 }));
      }),
    );
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("renders honest empty state, offline badge, attaches X-VetLock-Token, and makes zero external requests", async () => {
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={qc}>
        <App />
      </QueryClientProvider>,
    );

    expect(screen.getByText(/Offline Mode · Local Only/i)).toBeInTheDocument();
    await waitFor(() => {
      expect(screen.getByText(/No offline scans recorded yet/i)).toBeInTheDocument();
    });

    // Zero external network requests; every fetch is relative /api/v1/* with session token
    expect(seenUrls.length).toBeGreaterThan(0);
    for (const url of seenUrls) {
      expect(url.startsWith("/api/v1/")).toBe(true);
    }
    expect(seenTokens.every((t) => t === "unit-test-token")).toBe(true);
  });

  it("opens and closes the RemediationDrawer on Findings click and Escape key", async () => {
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={qc}>
        <App />
      </QueryClientProvider>,
    );

    fireEvent.click(screen.getByRole("button", { name: /^Findings$/i }));
    await waitFor(() => {
      expect(screen.getByText("VL102")).toBeInTheDocument();
    });

    fireEvent.click(screen.getByText("VL102"));
    await waitFor(() => {
      expect(screen.getByRole("dialog")).toBeInTheDocument();
      expect(screen.getByText(/Remove untrusted prompt override text/i)).toBeInTheDocument();
    });

    fireEvent.keyDown(window, { key: "Escape" });
    await waitFor(() => {
      expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    });
  });
});
