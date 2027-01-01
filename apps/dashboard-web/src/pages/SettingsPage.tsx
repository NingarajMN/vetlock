import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Lock } from "lucide-react";
import { useEffect, useState } from "react";
import { apiFetch } from "../api/client";
import type { SettingsResponse, ThemeMode } from "../api/types";
import { ErrorAlert, LoadingSkeleton } from "../components/States";

export function SettingsPage({
  theme,
  onThemeChange,
}: {
  theme: ThemeMode;
  onThemeChange: (mode: ThemeMode) => void;
}) {
  const queryClient = useQueryClient();
  const [policyPath, setPolicyPath] = useState("");
  const [pinsPath, setPinsPath] = useState("");
  const [obsPath, setObsPath] = useState("");
  const [auditPath, setAuditPath] = useState("");
  const [retention, setRetention] = useState("200");
  const [savedNotice, setSavedNotice] = useState(false);

  const query = useQuery({
    queryKey: ["settings"],
    queryFn: () => apiFetch<SettingsResponse>("/api/v1/settings"),
  });

  useEffect(() => {
    if (!query.data) return;
    setPolicyPath(query.data.policy_path ?? "");
    setPinsPath(query.data.pins_path ?? "");
    setObsPath(query.data.observatory_db_path ?? "");
    setAuditPath(query.data.guard_audit_log_path ?? "");
    setRetention(String(query.data.retention_scans));
  }, [query.data]);

  const saveMutation = useMutation({
    mutationFn: () =>
      apiFetch<SettingsResponse>("/api/v1/settings", {
        method: "PUT",
        body: JSON.stringify({
          policy_path: policyPath.trim(),
          pins_path: pinsPath.trim(),
          observatory_db_path: obsPath.trim(),
          guard_audit_log_path: auditPath.trim(),
          theme,
          retention_scans: Number.parseInt(retention, 10) || 200,
        }),
      }),
    onSuccess: (updated) => {
      queryClient.setQueryData(["settings"], updated);
      setSavedNotice(true);
      window.setTimeout(() => setSavedNotice(false), 2500);
    },
  });

  if (query.isLoading) return <LoadingSkeleton rows={4} />;
  if (query.isError) return <ErrorAlert error={query.error} onRetry={() => void query.refetch()} />;

  const data = query.data!;

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold tracking-tight">Settings &amp; Privacy</h1>
        <p className="mt-1 text-sm" style={{ color: "var(--text-muted)" }}>
          Configure local absolute paths and theme preferences. All paths reject symlinks and stay strictly on your machine.
        </p>
      </div>

      <div className="rounded-lg border border-teal-500/40 bg-teal-50/70 p-4 text-sm dark:bg-teal-950/40">
        <div className="flex items-center gap-2 font-semibold">
          <Lock className="h-4 w-4" aria-hidden="true" />
          <span>Privacy &amp; Offline Guarantees</span>
        </div>
        <ul className="mt-2 list-disc space-y-1 pl-5 text-xs">
          <li>Offline mode: <strong>{data.privacy.offline_mode ? "Enabled" : "Disabled"}</strong> (zero external CDN requests)</li>
          <li>Telemetry: <strong>{data.privacy.telemetry_enabled ? "Enabled" : "Disabled (Zero telemetry)"}</strong></li>
          <li>Live MCP server execution: <strong>{data.privacy.live_connect_enabled ? "Enabled" : "Disabled"}</strong></li>
          <li>Local SQLite database: <code className="font-mono">{data.defaults.dashboard_db_path}</code></li>
        </ul>
      </div>

      <form
        className="surface-card space-y-4 p-5"
        onSubmit={(e) => {
          e.preventDefault();
          saveMutation.mutate();
        }}
      >
        <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
          <label className="block text-xs">
            <span style={{ color: "var(--text-muted)" }}>Policy file (vetlock.yaml)</span>
            <input
              type="text"
              value={policyPath}
              onChange={(e) => setPolicyPath(e.target.value)}
              placeholder="Leave blank for workspace/MDM default"
              className="surface-card mt-1 w-full px-3 py-2 font-mono text-xs"
            />
          </label>
          <label className="block text-xs">
            <span style={{ color: "var(--text-muted)" }}>PinStore path (default: {data.defaults.pins_path})</span>
            <input
              type="text"
              value={pinsPath}
              onChange={(e) => setPinsPath(e.target.value)}
              className="surface-card mt-1 w-full px-3 py-2 font-mono text-xs"
            />
          </label>
          <label className="block text-xs">
            <span style={{ color: "var(--text-muted)" }}>Observatory DB path (read-only)</span>
            <input
              type="text"
              value={obsPath}
              onChange={(e) => setObsPath(e.target.value)}
              placeholder={data.defaults.observatory_db_path}
              className="surface-card mt-1 w-full px-3 py-2 font-mono text-xs"
            />
          </label>
          <label className="block text-xs">
            <span style={{ color: "var(--text-muted)" }}>Guard audit log JSONL path</span>
            <input
              type="text"
              value={auditPath}
              onChange={(e) => setAuditPath(e.target.value)}
              className="surface-card mt-1 w-full px-3 py-2 font-mono text-xs"
            />
          </label>
          <label className="block text-xs">
            <span style={{ color: "var(--text-muted)" }}>Theme</span>
            <select
              value={theme}
              onChange={(e) => onThemeChange(e.target.value as ThemeMode)}
              className="surface-card mt-1 w-full px-3 py-2 text-sm"
            >
              <option value="system">System</option>
              <option value="light">Light</option>
              <option value="dark">Dark</option>
            </select>
          </label>
          <label className="block text-xs">
            <span style={{ color: "var(--text-muted)" }}>Scan history retention (1–10,000)</span>
            <input
              type="number"
              min={1}
              max={10000}
              value={retention}
              onChange={(e) => setRetention(e.target.value)}
              className="surface-card mt-1 w-full px-3 py-2 font-mono text-xs"
            />
          </label>
        </div>

        {saveMutation.isError ? <ErrorAlert error={saveMutation.error} /> : null}
        {savedNotice ? (
          <p role="status" className="text-xs font-semibold text-teal-700 dark:text-teal-300">
            Settings saved locally.
          </p>
        ) : null}

        <button type="submit" className="btn-primary text-sm" disabled={saveMutation.isPending}>
          {saveMutation.isPending ? "Saving..." : "Save Settings"}
        </button>
      </form>
    </div>
  );
}
