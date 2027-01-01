import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { RefreshCw } from "lucide-react";
import { useState } from "react";
import { apiFetch } from "../api/client";
import type { InventoryResponse } from "../api/types";
import { EmptyState, ErrorAlert, LoadingSkeleton } from "../components/States";

export function InventoryPage() {
  const queryClient = useQueryClient();
  const [search, setSearch] = useState("");
  const [transportFilter, setTransportFilter] = useState<string>("all");

  const query = useQuery({
    queryKey: ["inventory"],
    queryFn: () => apiFetch<InventoryResponse>("/api/v1/inventory"),
  });

  const refreshMutation = useMutation({
    mutationFn: () => apiFetch<InventoryResponse>("/api/v1/inventory?refresh=true"),
    onSuccess: (data) => {
      queryClient.setQueryData(["inventory"], data);
    },
  });

  if (query.isLoading) return <LoadingSkeleton rows={5} />;
  if (query.isError) return <ErrorAlert error={query.error} onRetry={() => void query.refetch()} />;

  const data = query.data!;
  const users = data.bundle?.users ?? [];
  const allServers = users.flatMap((u) => u.servers);
  const allSkills = users.flatMap((u) => u.skills);

  const needle = search.trim().toLowerCase();
  const filteredServers = allServers.filter((srv) => {
    if (transportFilter !== "all" && srv.transport !== transportFilter) return false;
    if (!needle) return true;
    return (
      srv.client.toLowerCase().includes(needle) ||
      srv.name.toLowerCase().includes(needle) ||
      srv.source_path.toLowerCase().includes(needle)
    );
  });

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold tracking-tight">AI Inventory</h1>
          <p className="mt-1 text-sm" style={{ color: "var(--text-muted)" }}>
            Zero-source-code inventory of local AI clients, MCP servers (env/header key names only), and skills.
          </p>
        </div>
        <button
          type="button"
          className="btn-primary inline-flex items-center gap-1.5 text-sm"
          disabled={refreshMutation.isPending}
          onClick={() => refreshMutation.mutate()}
        >
          <RefreshCw className={`h-4 w-4 ${refreshMutation.isPending ? "animate-spin" : ""}`} aria-hidden="true" />
          {data.collected ? "Refresh Inventory" : "Collect Offline Inventory"}
        </button>
      </div>

      {refreshMutation.isError ? <ErrorAlert error={refreshMutation.error} /> : null}

      {!data.collected || !data.bundle ? (
        <EmptyState
          title="Inventory not collected yet"
          description="Click Collect Offline Inventory to enumerate local AI clients, MCP server entries, and installed skills without reading secret values or source code."
        />
      ) : (
        <>
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
            <div className="surface-card p-4">
              <div className="text-xs uppercase" style={{ color: "var(--text-muted)" }}>Servers</div>
              <div className="mt-1 text-2xl font-bold">{data.bundle.summary.servers}</div>
            </div>
            <div className="surface-card p-4">
              <div className="text-xs uppercase" style={{ color: "var(--text-muted)" }}>Skills</div>
              <div className="mt-1 text-2xl font-bold">{data.bundle.summary.skills}</div>
            </div>
            <div className="surface-card p-4">
              <div className="text-xs uppercase" style={{ color: "var(--text-muted)" }}>Collected At</div>
              <div className="mt-1 text-sm font-medium">{new Date(data.bundle.generated_at).toLocaleString()}</div>
            </div>
          </div>

          <div className="flex flex-wrap gap-3">
            <input
              type="search"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search servers by client, name, or path..."
              aria-label="Search MCP servers"
              className="surface-card flex-1 px-3 py-2 text-sm"
            />
            <select
              value={transportFilter}
              onChange={(e) => setTransportFilter(e.target.value)}
              aria-label="Filter by transport"
              className="surface-card px-3 py-2 text-sm"
            >
              <option value="all">All transports</option>
              <option value="stdio">stdio</option>
              <option value="http">http</option>
            </select>
          </div>

          <div className="surface-card overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="border-b text-xs uppercase" style={{ borderColor: "var(--border-subtle)", color: "var(--text-muted)" }}>
                <tr>
                  <th className="px-4 py-3">Client</th>
                  <th className="px-4 py-3">Server</th>
                  <th className="px-4 py-3">Transport</th>
                  <th className="px-4 py-3">Env / Header Keys</th>
                  <th className="px-4 py-3">Source Path</th>
                </tr>
              </thead>
              <tbody className="divide-y" style={{ borderColor: "var(--border-subtle)" }}>
                {filteredServers.length === 0 ? (
                  <tr>
                    <td colSpan={5} className="px-4 py-6 text-center" style={{ color: "var(--text-muted)" }}>
                      No MCP servers match the current filter.
                    </td>
                  </tr>
                ) : (
                  filteredServers.map((srv, idx) => (
                    <tr key={`${srv.client}:${srv.name}:${idx}`}>
                      <td className="px-4 py-3 font-medium">{srv.client}</td>
                      <td className="px-4 py-3 font-mono text-xs">{srv.name}</td>
                      <td className="px-4 py-3 font-mono text-xs">{srv.transport}</td>
                      <td className="px-4 py-3 font-mono text-xs">
                        {[...(srv.env_keys ?? []), ...(srv.header_keys ?? [])].join(", ") || "—"}
                      </td>
                      <td className="px-4 py-3 font-mono text-xs break-all">{srv.source_path}</td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>

          {allSkills.length > 0 ? (
            <div className="surface-card p-4">
              <h2 className="text-sm font-semibold">Discovered Skills ({allSkills.length})</h2>
              <ul className="mt-3 divide-y text-xs" style={{ borderColor: "var(--border-subtle)" }}>
                {allSkills.map((sk, idx) => (
                  <li key={`${sk.path}:${idx}`} className="flex flex-wrap justify-between gap-2 py-2">
                    <span className="font-mono font-medium">{sk.client}:{sk.name}</span>
                    <span className="font-mono break-all" style={{ color: "var(--text-muted)" }}>{sk.path}</span>
                  </li>
                ))}
              </ul>
            </div>
          ) : null}
        </>
      )}
    </div>
  );
}
