import { useQuery } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";
import { apiFetch } from "../api/client";
import type { FindingItem, Paginated } from "../api/types";
import { RemediationDrawer } from "../components/RemediationDrawer";
import { SeverityBadge } from "../components/SeverityBadge";
import { EmptyState, ErrorAlert, LoadingSkeleton } from "../components/States";

export function FindingsPage({ scanId }: { scanId: number | null }) {
  const [search, setSearch] = useState("");
  const [severity, setSeverity] = useState("");
  const [sort, setSort] = useState<"severity" | "rule_id" | "target_key">("severity");
  const [selectedId, setSelectedId] = useState<number | null>(null);
  const searchRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "/" && document.activeElement?.tagName !== "INPUT" && document.activeElement?.tagName !== "TEXTAREA") {
        e.preventDefault();
        searchRef.current?.focus();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  const params = new URLSearchParams({ sort, limit: "200", offset: "0" });
  if (scanId !== null) params.set("scan_id", String(scanId));
  if (severity) params.set("severity", severity);
  if (search.trim()) params.set("q", search.trim());

  const query = useQuery({
    queryKey: ["findings", scanId, severity, search, sort],
    queryFn: () => apiFetch<Paginated<FindingItem> & { scan_id: number | null }>(`/api/v1/findings?${params.toString()}`),
  });

  const detailQuery = useQuery({
    queryKey: ["finding-detail", selectedId],
    queryFn: () => apiFetch<FindingItem>(`/api/v1/findings/${selectedId}`),
    enabled: selectedId !== null,
  });

  if (query.isLoading) return <LoadingSkeleton rows={5} />;
  if (query.isError) return <ErrorAlert error={query.error} onRetry={() => void query.refetch()} />;

  const items = query.data!.items;

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-2xl font-bold tracking-tight">Findings</h1>
        <p className="mt-1 text-sm" style={{ color: "var(--text-muted)" }}>
          {query.data!.scan_id
            ? `Showing redacted findings from Scan #${query.data!.scan_id}. Press '/' to search or click any row for remediation.`
            : "Run an offline scan to inspect findings."}
        </p>
      </div>

      <div className="flex flex-wrap gap-3">
        <input
          ref={searchRef}
          type="search"
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          placeholder="Search rule ID, target, tool, or message (press /)..."
          aria-label="Search findings"
          className="surface-card flex-1 px-3 py-2 text-sm"
        />
        <select
          value={severity}
          onChange={(e) => setSeverity(e.target.value)}
          aria-label="Filter by severity"
          className="surface-card px-3 py-2 text-sm"
        >
          <option value="">All severities</option>
          <option value="critical">CRITICAL</option>
          <option value="high">HIGH</option>
          <option value="medium">MEDIUM</option>
          <option value="low">LOW</option>
          <option value="info">INFO</option>
        </select>
        <select
          value={sort}
          onChange={(e) => setSort(e.target.value as "severity" | "rule_id" | "target_key")}
          aria-label="Sort findings"
          className="surface-card px-3 py-2 text-sm"
        >
          <option value="severity">Sort: Severity</option>
          <option value="rule_id">Sort: Rule ID</option>
          <option value="target_key">Sort: Target</option>
        </select>
      </div>

      {items.length === 0 ? (
        <EmptyState
          title="No findings match"
          description={
            query.data!.scan_id
              ? "Zero findings matched your current filters for this scan."
              : "No completed scans exist yet."
          }
        />
      ) : (
        <div className="surface-card overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className="border-b text-xs uppercase" style={{ borderColor: "var(--border-subtle)", color: "var(--text-muted)" }}>
              <tr>
                <th className="px-4 py-3" aria-sort={sort === "severity" ? "descending" : "none"}>Severity</th>
                <th className="px-4 py-3" aria-sort={sort === "rule_id" ? "ascending" : "none"}>Rule</th>
                <th className="px-4 py-3" aria-sort={sort === "target_key" ? "ascending" : "none"}>Target</th>
                <th className="px-4 py-3">Message</th>
              </tr>
            </thead>
            <tbody className="divide-y" style={{ borderColor: "var(--border-subtle)" }}>
              {items.map((item) => (
                <tr
                  key={item.id}
                  tabIndex={0}
                  onClick={() => setSelectedId(item.id)}
                  onKeyDown={(e) => {
                    if (e.key === "Enter" || e.key === " ") {
                      e.preventDefault();
                      setSelectedId(item.id);
                    }
                  }}
                  className="cursor-pointer hover:bg-slate-100/70 dark:hover:bg-slate-800/60"
                >
                  <td className="px-4 py-3"><SeverityBadge severity={item.severity} /></td>
                  <td className="px-4 py-3 font-mono text-xs font-semibold">{item.rule_id}</td>
                  <td className="px-4 py-3 font-mono text-xs">{item.target_key}</td>
                  <td className="px-4 py-3">{item.message}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      <RemediationDrawer
        finding={detailQuery.data ?? items.find((i) => i.id === selectedId) ?? null}
        onClose={() => setSelectedId(null)}
      />
    </div>
  );
}
