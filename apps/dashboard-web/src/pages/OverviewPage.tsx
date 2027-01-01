import { useQuery } from "@tanstack/react-query";
import { Play } from "lucide-react";
import { apiFetch } from "../api/client";
import type { OverviewResponse } from "../api/types";
import type { NavSection } from "../components/Layout";
import { SeverityBadge } from "../components/SeverityBadge";
import { EmptyState, ErrorAlert, IncompleteScanBanner, LoadingSkeleton } from "../components/States";

export function OverviewPage({
  onRunScan,
  scanRunning,
  onNavigate,
}: {
  onRunScan: () => void;
  scanRunning: boolean;
  onNavigate: (section: NavSection) => void;
}) {
  const query = useQuery({
    queryKey: ["overview"],
    queryFn: () => apiFetch<OverviewResponse>("/api/v1/overview"),
    refetchInterval: (q) => (q.state.data?.scan_running ? 1500 : false),
  });

  if (query.isLoading) return <LoadingSkeleton rows={5} />;
  if (query.isError) return <ErrorAlert error={query.error} onRetry={() => void query.refetch()} />;

  const data = query.data!;

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold tracking-tight">Overview</h1>
        <p className="mt-1 text-sm" style={{ color: "var(--text-muted)" }}>
          Local AI coding environment posture across discovered MCP configs, skills, policies, and guard hooks.
        </p>
      </div>

      {data.has_scans && data.scan_completeness.complete === false ? (
        <IncompleteScanBanner
          coverage={data.scan_completeness.coverage}
          errorCount={data.scan_completeness.error_count}
          failureCodes={data.scan_completeness.failure_codes}
        />
      ) : null}

      {!data.has_scans ? (
        <EmptyState
          title="No offline scans recorded yet"
          description="VetLock never fabricates telemetry or runs background scans without your action. Run your first offline scan to inspect local MCP server configs and agent skills."
          action={
            <>
              <button
                type="button"
                className="btn-primary inline-flex items-center gap-1.5 text-sm"
                disabled={scanRunning}
                onClick={onRunScan}
              >
                <Play className="h-4 w-4" aria-hidden="true" />
                Run First Offline Scan
              </button>
              <button
                type="button"
                className="btn-secondary text-sm"
                onClick={() => onNavigate("scans")}
              >
                Configure Custom Paths
              </button>
            </>
          }
        />
      ) : null}

      {/* 9 required overview metrics */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <div className="surface-card p-4">
          <div className="text-xs font-medium uppercase" style={{ color: "var(--text-muted)" }}>
            Discovered AI Clients
          </div>
          <div className="mt-2 text-2xl font-bold">{data.has_scans ? data.discovered_clients_count : "—"}</div>
        </div>

        <div className="surface-card p-4">
          <div className="text-xs font-medium uppercase" style={{ color: "var(--text-muted)" }}>
            MCP Servers
          </div>
          <div className="mt-2 text-2xl font-bold">{data.has_scans ? data.mcp_server_count.total : "—"}</div>
          <div className="mt-1 text-xs" style={{ color: "var(--text-muted)" }}>
            {data.mcp_server_count.stdio} stdio · {data.mcp_server_count.http} http
          </div>
        </div>

        <div className="surface-card p-4">
          <div className="text-xs font-medium uppercase" style={{ color: "var(--text-muted)" }}>
            Installed Skills &amp; Rules
          </div>
          <div className="mt-2 text-2xl font-bold">{data.has_scans ? data.installed_skills_count : "—"}</div>
        </div>

        <div className="surface-card p-4">
          <div className="text-xs font-medium uppercase" style={{ color: "var(--text-muted)" }}>
            Scan Completeness
          </div>
          <div className="mt-2 text-lg font-bold">
            {data.scan_completeness.complete === null
              ? "Not scanned"
              : data.scan_completeness.complete
                ? "Complete"
                : `Incomplete (${data.scan_completeness.error_count} errors)`}
          </div>
          <div className="mt-1 text-xs" style={{ color: "var(--text-muted)" }}>
            Last scan: {data.last_successful_scan_at ? new Date(data.last_successful_scan_at).toLocaleString() : "Never"}
          </div>
        </div>
      </div>

      {/* Findings by severity + Policy + Guard */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        <div className="surface-card p-5">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold">Findings by Severity</h2>
            <button type="button" className="text-xs font-medium underline" onClick={() => onNavigate("findings")}>
              View all
            </button>
          </div>
          <div className="mt-4 space-y-2.5">
            {(["critical", "high", "medium", "low", "info"] as const).map((sev) => (
              <div key={sev} className="flex items-center justify-between">
                <SeverityBadge severity={sev} />
                <span className="font-mono text-sm font-semibold">{data.findings_by_severity[sev]}</span>
              </div>
            ))}
          </div>
        </div>

        <div className="surface-card p-5">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold">Policy Compliance</h2>
            <button type="button" className="text-xs font-medium underline" onClick={() => onNavigate("policies")}>
              Inspect
            </button>
          </div>
          <dl className="mt-4 space-y-2 text-sm">
            <div className="flex justify-between">
              <dt style={{ color: "var(--text-muted)" }}>Status</dt>
              <dd className="font-semibold uppercase">{data.policy_compliance.status}</dd>
            </div>
            <div className="flex justify-between">
              <dt style={{ color: "var(--text-muted)" }}>Source</dt>
              <dd className="font-mono text-xs">{data.policy_compliance.source}</dd>
            </div>
            <div className="flex justify-between">
              <dt style={{ color: "var(--text-muted)" }}>Violations</dt>
              <dd className="font-mono">{data.policy_compliance.violation_count ?? "—"}</dd>
            </div>
          </dl>
        </div>

        <div className="surface-card p-5">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold">Guard Hook Status</h2>
            <button type="button" className="text-xs font-medium underline" onClick={() => onNavigate("guard")}>
              Details
            </button>
          </div>
          <dl className="mt-4 space-y-2 text-sm">
            <div className="flex justify-between">
              <dt style={{ color: "var(--text-muted)" }}>User Scope</dt>
              <dd className="font-mono text-xs">
                {data.guard_summary.installed_clients.length > 0
                  ? data.guard_summary.installed_clients.join(", ")
                  : "None installed"}
              </dd>
            </div>
            <div className="flex justify-between">
              <dt style={{ color: "var(--text-muted)" }}>Managed Scope</dt>
              <dd className="font-mono text-xs">
                {data.guard_summary.managed_clients.length > 0
                  ? data.guard_summary.managed_clients.join(", ")
                  : "None installed"}
              </dd>
            </div>
            <div className="flex justify-between">
              <dt style={{ color: "var(--text-muted)" }}>MDM Settings</dt>
              <dd>{data.guard_summary.mdm_active ? "Active" : "Not configured"}</dd>
            </div>
          </dl>
        </div>
      </div>

      {/* Recent changes */}
      <div className="surface-card p-5">
        <div className="flex items-center justify-between">
          <h2 className="text-sm font-semibold">Recent Configuration &amp; Pin Changes</h2>
          <button type="button" className="text-xs font-medium underline" onClick={() => onNavigate("history")}>
            Full timeline
          </button>
        </div>
        {data.recent_changes.length === 0 ? (
          <p className="mt-3 text-sm" style={{ color: "var(--text-muted)" }}>
            No configuration or pin baseline mutations recorded yet. Run multiple scans to track drift over time.
          </p>
        ) : (
          <ul className="mt-3 divide-y text-sm" style={{ borderColor: "var(--border-subtle)" }}>
            {data.recent_changes.map((evt, idx) => (
              <li key={idx} className="flex flex-wrap items-center justify-between gap-2 py-2">
                <div>
                  <span className="mr-2 rounded bg-slate-200 px-1.5 py-0.5 font-mono text-xs uppercase dark:bg-slate-800">
                    {evt.event}
                  </span>
                  <span className="font-mono text-xs">{evt.target_key}</span>
                </div>
                <span className="text-xs" style={{ color: "var(--text-muted)" }}>
                  Scan #{evt.scan_id} · {new Date(evt.observed_at).toLocaleString()}
                </span>
              </li>
            ))}
          </ul>
        )}
      </div>
    </div>
  );
}
