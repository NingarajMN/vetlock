import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { apiFetch } from "../api/client";
import type { Paginated, RegistryTargetItem } from "../api/types";
import { EmptyState, ErrorAlert, LoadingSkeleton } from "../components/States";

export function RegistryPage() {
  const [grade, setGrade] = useState("");
  const [q, setQ] = useState("");

  const params = new URLSearchParams({ limit: "100", offset: "0" });
  if (grade) params.set("grade", grade);
  if (q.trim()) params.set("q", q.trim());

  const query = useQuery({
    queryKey: ["registry", grade, q],
    queryFn: () =>
      apiFetch<Paginated<RegistryTargetItem> & { available: boolean; db_path: string }>(
        `/api/v1/registry/targets?${params.toString()}`,
      ),
  });

  if (query.isLoading) return <LoadingSkeleton rows={4} />;
  if (query.isError) return <ErrorAlert error={query.error} onRetry={() => void query.refetch()} />;

  const data = query.data!;

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold tracking-tight">Trust Registry</h1>
        <p className="mt-1 text-sm" style={{ color: "var(--text-muted)" }}>
          Read-only view of your local Observatory SQLite database. Unpolled targets always display honest Grade U (UNRATED).
        </p>
      </div>

      {!data.available ? (
        <EmptyState
          title="Local Observatory database not found"
          description={`No observatory.db exists at ${data.db_path}. Import or poll targets via 'vetlock observatory import' to populate trust scores.`}
        />
      ) : (
        <>
          <div className="flex flex-wrap gap-3">
            <input
              type="search"
              value={q}
              onChange={(e) => setQ(e.target.value)}
              placeholder="Search targets by canonical ID or display name..."
              aria-label="Search trust registry"
              className="surface-card flex-1 px-3 py-2 text-sm"
            />
            <select
              value={grade}
              onChange={(e) => setGrade(e.target.value)}
              aria-label="Filter by grade"
              className="surface-card px-3 py-2 text-sm"
            >
              <option value="">All grades</option>
              <option value="A">Grade A</option>
              <option value="B">Grade B</option>
              <option value="C">Grade C</option>
              <option value="D">Grade D</option>
              <option value="F">Grade F</option>
              <option value="U">Grade U (UNRATED)</option>
            </select>
          </div>

          <div className="surface-card overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="border-b text-xs uppercase" style={{ borderColor: "var(--border-subtle)", color: "var(--text-muted)" }}>
                <tr>
                  <th className="px-4 py-3">Target</th>
                  <th className="px-4 py-3">Grade</th>
                  <th className="px-4 py-3">Score</th>
                  <th className="px-4 py-3">Freshness</th>
                  <th className="px-4 py-3">Confidence</th>
                  <th className="px-4 py-3">Drifts</th>
                </tr>
              </thead>
              <tbody className="divide-y" style={{ borderColor: "var(--border-subtle)" }}>
                {data.items.length === 0 ? (
                  <tr>
                    <td colSpan={6} className="px-4 py-6 text-center" style={{ color: "var(--text-muted)" }}>
                      No targets match the current filter.
                    </td>
                  </tr>
                ) : (
                  data.items.map((item) => (
                    <tr key={item.canonical_id_hash}>
                      <td className="px-4 py-3">
                        <div className="font-medium">{item.display_name}</div>
                        <div className="font-mono text-xs" style={{ color: "var(--text-muted)" }}>
                          {item.canonical_id}
                        </div>
                      </td>
                      <td className="px-4 py-3 font-mono font-bold">
                        {item.grade === "U" ? "U (UNRATED)" : item.grade}
                      </td>
                      <td className="px-4 py-3 font-mono text-xs">{item.score === null ? "—" : item.score}</td>
                      <td className="px-4 py-3 font-mono text-xs">{item.freshness_status}</td>
                      <td className="px-4 py-3 font-mono text-xs">{item.confidence}</td>
                      <td className="px-4 py-3 font-mono text-xs">{item.drift_count}</td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </>
      )}
    </div>
  );
}
