import { useQuery } from "@tanstack/react-query";
import { apiFetch } from "../api/client";
import type { GuardStatusResponse, Paginated } from "../api/types";
import { ErrorAlert, LoadingSkeleton } from "../components/States";

export function GuardPage() {
  const statusQuery = useQuery({
    queryKey: ["guard-status"],
    queryFn: () => apiFetch<GuardStatusResponse>("/api/v1/guard/status"),
  });

  const auditQuery = useQuery({
    queryKey: ["guard-audit-log"],
    queryFn: () =>
      apiFetch<Paginated<Record<string, unknown>> & { configured: boolean; exists?: boolean }>(
        "/api/v1/guard/audit-log?limit=25&offset=0",
      ),
  });

  if (statusQuery.isLoading) return <LoadingSkeleton rows={4} />;
  if (statusQuery.isError) return <ErrorAlert error={statusQuery.error} onRetry={() => void statusQuery.refetch()} />;

  const data = statusQuery.data!;

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold tracking-tight">Guard Status</h1>
        <p className="mt-1 text-sm" style={{ color: "var(--text-muted)" }}>
          Read-only view of VetLock offline IDE guard hooks (user &amp; managed scopes) and OS MDM configuration.
        </p>
      </div>

      <div className="surface-card p-5 text-sm">
        <h2 className="text-sm font-semibold">Managed MDM Provenance</h2>
        <dl className="mt-3 grid grid-cols-1 gap-3 sm:grid-cols-3 text-xs">
          <div>
            <dt style={{ color: "var(--text-muted)" }}>Configured</dt>
            <dd className="mt-1 font-semibold">{data.mdm_settings.is_configured ? "Yes" : "No"}</dd>
          </div>
          <div>
            <dt style={{ color: "var(--text-muted)" }}>PolicyPath</dt>
            <dd className="mt-1 font-mono break-all">{data.mdm_settings.policy_path ?? "—"}</dd>
          </div>
          <div>
            <dt style={{ color: "var(--text-muted)" }}>FailMode</dt>
            <dd className="mt-1 font-mono">{data.mdm_settings.fail_mode ?? "—"}</dd>
          </div>
        </dl>
      </div>

      <div className="surface-card overflow-x-auto">
        <table className="w-full text-left text-sm">
          <thead className="border-b text-xs uppercase" style={{ borderColor: "var(--border-subtle)", color: "var(--text-muted)" }}>
            <tr>
              <th className="px-4 py-3">Client</th>
              <th className="px-4 py-3">Scope</th>
              <th className="px-4 py-3">Installed</th>
              <th className="px-4 py-3">Events</th>
              <th className="px-4 py-3">Hook Path</th>
            </tr>
          </thead>
          <tbody className="divide-y" style={{ borderColor: "var(--border-subtle)" }}>
            {data.statuses.map((st, idx) => (
              <tr key={`${st.client}:${st.scope}:${idx}`}>
                <td className="px-4 py-3 font-mono text-xs font-semibold">{st.client}</td>
                <td className="px-4 py-3 font-mono text-xs">{st.scope}</td>
                <td className="px-4 py-3 text-xs">
                  {st.error ? (
                    <span className="text-red-700 dark:text-red-300">Error: {st.error}</span>
                  ) : st.installed ? (
                    <span className="font-semibold text-teal-700 dark:text-teal-300">Installed</span>
                  ) : (
                    <span style={{ color: "var(--text-muted)" }}>Not installed</span>
                  )}
                </td>
                <td className="px-4 py-3 font-mono text-xs">{st.events.join(", ") || "—"}</td>
                <td className="px-4 py-3 font-mono text-xs break-all">{st.target_path}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <div className="surface-card p-5 text-sm">
        <h2 className="text-sm font-semibold">Recent Redacted Audit Log Entries</h2>
        {auditQuery.data?.configured ? (
          auditQuery.data.items.length === 0 ? (
            <p className="mt-2 text-xs" style={{ color: "var(--text-muted)" }}>
              No audit log entries recorded yet.
            </p>
          ) : (
            <pre
              className="mt-3 max-h-64 overflow-auto rounded p-3 font-mono text-xs"
              style={{ backgroundColor: "var(--bg-elevated)" }}
            >
              {JSON.stringify(auditQuery.data.items, null, 2)}
            </pre>
          )
        ) : (
          <p className="mt-2 text-xs" style={{ color: "var(--text-muted)" }}>
            Configure a Guard Audit Log JSONL path in Settings to inspect redacted hook decisions here.
          </p>
        )}
      </div>
    </div>
  );
}
