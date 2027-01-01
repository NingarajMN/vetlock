import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { apiFetch } from "../api/client";
import type { HistoryEvent, Paginated } from "../api/types";
import { EmptyState, ErrorAlert, LoadingSkeleton } from "../components/States";

export function HistoryPage() {
  const [target, setTarget] = useState("");
  const params = new URLSearchParams({ limit: "100", offset: "0" });
  if (target.trim()) params.set("target", target.trim());

  const query = useQuery({
    queryKey: ["history", target],
    queryFn: () => apiFetch<Paginated<HistoryEvent>>(`/api/v1/history?${params.toString()}`),
  });

  if (query.isLoading) return <LoadingSkeleton rows={4} />;
  if (query.isError) return <ErrorAlert error={query.error} onRetry={() => void query.refetch()} />;

  const items = query.data!.items;

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold tracking-tight">Configuration History</h1>
        <p className="mt-1 text-sm" style={{ color: "var(--text-muted)" }}>
          Chronological timeline of MCP config SHA-256 changes, skill updates, and VL300–VL305 pin drift events.
        </p>
      </div>

      <input
        type="search"
        value={target}
        onChange={(e) => setTarget(e.target.value)}
        placeholder="Filter timeline by target key..."
        aria-label="Filter history by target"
        className="surface-card w-full max-w-md px-3 py-2 text-sm"
      />

      {items.length === 0 ? (
        <EmptyState
          title="No configuration changes recorded yet"
          description="VetLock records SHA-256 metadata snapshots across scans without storing raw secret values. Run additional scans to track mutations over time."
        />
      ) : (
        <div className="surface-card divide-y" style={{ borderColor: "var(--border-subtle)" }}>
          {items.map((evt, idx) => (
            <div key={idx} className="flex flex-wrap items-start justify-between gap-3 p-4 text-sm">
              <div className="space-y-1">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="rounded bg-slate-200 px-2 py-0.5 font-mono text-xs font-semibold uppercase dark:bg-slate-800">
                    {evt.event}
                  </span>
                  <span className="font-mono text-xs font-semibold">{evt.target_key}</span>
                  {evt.rule_id ? <span className="font-mono text-xs">{evt.rule_id}</span> : null}
                </div>
                {evt.message ? <p className="text-xs">{evt.message}</p> : null}
                {evt.old_sha256 || evt.new_sha256 ? (
                  <p className="font-mono text-xs" style={{ color: "var(--text-muted)" }}>
                    {evt.old_sha256 ? `${evt.old_sha256.slice(0, 12)}…` : "none"} →{" "}
                    {evt.new_sha256 ? `${evt.new_sha256.slice(0, 12)}…` : "removed"}
                  </p>
                ) : null}
              </div>
              <div className="text-xs" style={{ color: "var(--text-muted)" }}>
                Scan #{evt.scan_id} · {new Date(evt.observed_at).toLocaleString()}
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
