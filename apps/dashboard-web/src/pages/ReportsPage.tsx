import { useQuery } from "@tanstack/react-query";
import { Download } from "lucide-react";
import { useState } from "react";
import { apiFetch, downloadReport } from "../api/client";
import type { Paginated, ScanRun } from "../api/types";
import { EmptyState, ErrorAlert, LoadingSkeleton } from "../components/States";

export function ReportsPage() {
  const [downloadError, setDownloadError] = useState<unknown>(null);
  const query = useQuery({
    queryKey: ["scans"],
    queryFn: () => apiFetch<Paginated<ScanRun>>("/api/v1/scans?limit=50&offset=0"),
  });

  if (query.isLoading) return <LoadingSkeleton rows={4} />;
  if (query.isError) return <ErrorAlert error={query.error} onRetry={() => void query.refetch()} />;

  const completed = query.data!.items.filter((s) => s.status === "completed");

  const handleDownload = async (scanId: number, format: "json" | "sarif") => {
    setDownloadError(null);
    try {
      await downloadReport(scanId, format);
    } catch (err) {
      setDownloadError(err);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold tracking-tight">Reports</h1>
        <p className="mt-1 text-sm" style={{ color: "var(--text-muted)" }}>
          Download redacted VetLock JSON v1 and SARIF 2.1.0 reports from any completed local scan.
        </p>
      </div>

      {downloadError ? <ErrorAlert error={downloadError} /> : null}

      {completed.length === 0 ? (
        <EmptyState
          title="No completed scans available for export"
          description="Complete an offline scan first to export JSON v1 or SARIF 2.1.0 reports."
        />
      ) : (
        <div className="surface-card overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className="border-b text-xs uppercase" style={{ borderColor: "var(--border-subtle)", color: "var(--text-muted)" }}>
              <tr>
                <th className="px-4 py-3">Scan</th>
                <th className="px-4 py-3">Completed</th>
                <th className="px-4 py-3">Workspace</th>
                <th className="px-4 py-3">Exports</th>
              </tr>
            </thead>
            <tbody className="divide-y" style={{ borderColor: "var(--border-subtle)" }}>
              {completed.map((scan) => (
                <tr key={scan.id}>
                  <td className="px-4 py-3 font-mono text-xs">#{scan.id}</td>
                  <td className="px-4 py-3 text-xs">
                    {scan.finished_at ? new Date(scan.finished_at).toLocaleString() : "—"}
                  </td>
                  <td className="px-4 py-3 font-mono text-xs break-all">{scan.workspace_path}</td>
                  <td className="px-4 py-3">
                    <div className="flex flex-wrap gap-2">
                      <button
                        type="button"
                        className="btn-secondary inline-flex items-center gap-1 text-xs"
                        onClick={() => void handleDownload(scan.id, "json")}
                      >
                        <Download className="h-3.5 w-3.5" aria-hidden="true" />
                        JSON v1
                      </button>
                      <button
                        type="button"
                        className="btn-secondary inline-flex items-center gap-1 text-xs"
                        onClick={() => void handleDownload(scan.id, "sarif")}
                      >
                        <Download className="h-3.5 w-3.5" aria-hidden="true" />
                        SARIF 2.1.0
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      <div className="surface-card p-4 text-xs">
        <div className="font-semibold uppercase" style={{ color: "var(--text-muted)" }}>
          CLI Equivalent Commands
        </div>
        <pre className="mt-2 overflow-x-auto rounded p-3 font-mono" style={{ backgroundColor: "var(--bg-elevated)" }}>
          {`vetlock scan --json > vetlock-report.json\nvetlock scan --sarif --ci --fail-on high > vetlock.sarif`}
        </pre>
      </div>
    </div>
  );
}
