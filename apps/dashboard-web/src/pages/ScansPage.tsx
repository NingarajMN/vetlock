import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Play } from "lucide-react";
import { useState } from "react";
import { apiFetch } from "../api/client";
import type { Paginated, ScanRun } from "../api/types";
import { EmptyState, ErrorAlert, LoadingSkeleton } from "../components/States";

export function ScansPage({ onSelectScan }: { onSelectScan: (scanId: number) => void }) {
  const queryClient = useQueryClient();
  const [workspacePath, setWorkspacePath] = useState("");
  const [configPath, setConfigPath] = useState("");
  const [includeSkills, setIncludeSkills] = useState(true);
  const [includePins, setIncludePins] = useState(true);

  const query = useQuery({
    queryKey: ["scans"],
    queryFn: () => apiFetch<Paginated<ScanRun>>("/api/v1/scans?limit=50&offset=0"),
    refetchInterval: (q) =>
      q.state.data?.items.some((s) => s.status === "running") ? 1500 : false,
  });

  const startMutation = useMutation({
    mutationFn: () =>
      apiFetch<{ scan_id: number; status: string }>("/api/v1/scans", {
        method: "POST",
        body: JSON.stringify({
          workspace_path: workspacePath.trim() || null,
          config_paths: configPath.trim() ? [configPath.trim()] : [],
          include_configs: true,
          include_skills: includeSkills,
          include_pins: includePins,
        }),
      }),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ["scans"] });
      void queryClient.invalidateQueries({ queryKey: ["overview"] });
      void queryClient.invalidateQueries({ queryKey: ["findings"] });
    },
  });

  if (query.isLoading) return <LoadingSkeleton rows={4} />;
  if (query.isError) return <ErrorAlert error={query.error} onRetry={() => void query.refetch()} />;

  const scans = query.data!.items;

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold tracking-tight">Scan Results</h1>
        <p className="mt-1 text-sm" style={{ color: "var(--text-muted)" }}>
          Trigger strictly offline scans and inspect historical coverage, warnings, and errors.
        </p>
      </div>

      <form
        className="surface-card space-y-4 p-5"
        onSubmit={(e) => {
          e.preventDefault();
          startMutation.mutate();
        }}
      >
        <h2 className="text-sm font-semibold">Run Offline Scan</h2>
        <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
          <label className="block text-xs">
            <span style={{ color: "var(--text-muted)" }}>Workspace directory (optional absolute path)</span>
            <input
              type="text"
              value={workspacePath}
              onChange={(e) => setWorkspacePath(e.target.value)}
              placeholder="Defaults to current workspace"
              className="surface-card mt-1 w-full px-3 py-2 font-mono text-xs"
            />
          </label>
          <label className="block text-xs">
            <span style={{ color: "var(--text-muted)" }}>Explicit MCP config file (optional absolute path)</span>
            <input
              type="text"
              value={configPath}
              onChange={(e) => setConfigPath(e.target.value)}
              placeholder="Leave blank to auto-discover"
              className="surface-card mt-1 w-full px-3 py-2 font-mono text-xs"
            />
          </label>
        </div>
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap gap-4 text-sm">
            <label className="inline-flex items-center gap-2">
              <input type="checkbox" checked={includeSkills} onChange={(e) => setIncludeSkills(e.target.checked)} />
              <span>Scan skills &amp; rules</span>
            </label>
            <label className="inline-flex items-center gap-2">
              <input type="checkbox" checked={includePins} onChange={(e) => setIncludePins(e.target.checked)} />
              <span>Diff against pins.json (read-only)</span>
            </label>
          </div>
          <button
            type="submit"
            className="btn-primary inline-flex items-center gap-1.5 text-sm"
            disabled={startMutation.isPending}
          >
            <Play className="h-4 w-4" aria-hidden="true" />
            {startMutation.isPending ? "Starting..." : "Start Offline Scan"}
          </button>
        </div>
        {startMutation.isError ? <ErrorAlert error={startMutation.error} /> : null}
      </form>

      {scans.length === 0 ? (
        <EmptyState
          title="No scan history"
          description="Run an offline scan above to record your first local posture snapshot."
        />
      ) : (
        <div className="surface-card overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className="border-b text-xs uppercase" style={{ borderColor: "var(--border-subtle)", color: "var(--text-muted)" }}>
              <tr>
                <th className="px-4 py-3">Scan</th>
                <th className="px-4 py-3">Status</th>
                <th className="px-4 py-3">Completeness</th>
                <th className="px-4 py-3">Findings (C/H/M/L)</th>
                <th className="px-4 py-3">Workspace</th>
                <th className="px-4 py-3">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y" style={{ borderColor: "var(--border-subtle)" }}>
              {scans.map((scan) => (
                <tr key={scan.id}>
                  <td className="px-4 py-3 font-mono text-xs">
                    #{scan.id}
                    <div style={{ color: "var(--text-muted)" }}>{new Date(scan.started_at).toLocaleString()}</div>
                  </td>
                  <td className="px-4 py-3 uppercase text-xs font-semibold">{scan.status}</td>
                  <td className="px-4 py-3 text-xs">
                    {scan.incomplete_scan ? (
                      <span className="font-semibold text-amber-700 dark:text-amber-300">Incomplete</span>
                    ) : (
                      <span>Complete</span>
                    )}
                  </td>
                  <td className="px-4 py-3 font-mono text-xs">
                    {scan.summary?.critical ?? 0} / {scan.summary?.high ?? 0} / {scan.summary?.medium ?? 0} /{" "}
                    {scan.summary?.low ?? 0}
                  </td>
                  <td className="px-4 py-3 font-mono text-xs break-all">{scan.workspace_path}</td>
                  <td className="px-4 py-3">
                    <button
                      type="button"
                      className="btn-secondary text-xs"
                      onClick={() => onSelectScan(scan.id)}
                    >
                      View Findings
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
