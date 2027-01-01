import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { apiFetch } from "../api/client";
import type { CompilePreviewResponse, PolicyCurrentResponse } from "../api/types";
import { EmptyState, ErrorAlert, LoadingSkeleton } from "../components/States";

export function PoliciesPage() {
  const queryClient = useQueryClient();
  const [checkResult, setCheckResult] = useState<{
    summary: { status: string; violation_count: number; incomplete_scan: boolean };
  } | null>(null);
  const [preview, setPreview] = useState<CompilePreviewResponse | null>(null);

  const query = useQuery({
    queryKey: ["policy-current"],
    queryFn: () => apiFetch<PolicyCurrentResponse>("/api/v1/policies/current"),
  });

  const checkMutation = useMutation({
    mutationFn: () =>
      apiFetch<{ summary: { status: string; violation_count: number; incomplete_scan: boolean } }>(
        "/api/v1/policies/check",
        { method: "POST", body: JSON.stringify({}) },
      ),
    onSuccess: (data) => {
      setCheckResult(data);
      void queryClient.invalidateQueries({ queryKey: ["policy-current"] });
      void queryClient.invalidateQueries({ queryKey: ["overview"] });
    },
  });

  const compileMutation = useMutation({
    mutationFn: () =>
      apiFetch<CompilePreviewResponse>("/api/v1/policies/compile-preview", {
        method: "POST",
        body: JSON.stringify({ targets: ["claude-code", "copilot", "cursor"] }),
      }),
    onSuccess: (data) => setPreview(data),
  });

  if (query.isLoading) return <LoadingSkeleton rows={4} />;
  if (query.isError) return <ErrorAlert error={query.error} onRetry={() => void query.refetch()} />;

  const data = query.data!;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold tracking-tight">Policies</h1>
          <p className="mt-1 text-sm" style={{ color: "var(--text-muted)" }}>
            Inspect active vetlock.yaml, run offline compliance checks, and preview cross-IDE compilation &amp; compatibility.
          </p>
        </div>
        {data.configured && data.valid ? (
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              className="btn-primary text-sm"
              disabled={checkMutation.isPending}
              onClick={() => checkMutation.mutate()}
            >
              {checkMutation.isPending ? "Checking..." : "Run Policy Check"}
            </button>
            <button
              type="button"
              className="btn-secondary text-sm"
              disabled={compileMutation.isPending}
              onClick={() => compileMutation.mutate()}
            >
              {compileMutation.isPending ? "Compiling..." : "Preview Cross-IDE Compile"}
            </button>
          </div>
        ) : null}
      </div>

      {checkMutation.isError ? <ErrorAlert error={checkMutation.error} /> : null}
      {compileMutation.isError ? <ErrorAlert error={compileMutation.error} /> : null}

      {!data.configured ? (
        <EmptyState
          title="No vetlock.yaml policy configured"
          description="Set a policy path in Settings, deploy one via MDM PolicyPath, or add vetlock.yaml to your workspace root."
        />
      ) : (
        <div className="surface-card space-y-3 p-5 text-sm">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <span className="font-semibold">Policy Source:</span>{" "}
              <span className="font-mono text-xs">{data.source}</span>
            </div>
            <span className={`font-semibold ${data.valid ? "text-teal-700 dark:text-teal-300" : "text-red-700 dark:text-red-300"}`}>
              {data.valid ? "Valid Schema" : "Invalid Schema"}
            </span>
          </div>
          <div className="font-mono text-xs break-all" style={{ color: "var(--text-muted)" }}>
            {data.policy_path}
          </div>
          {data.error ? <ErrorAlert error={new Error(data.error.message)} /> : null}
          {checkResult ? (
            <div className="rounded-lg p-3 text-xs" style={{ backgroundColor: "var(--bg-elevated)" }}>
              Latest check: <strong className="uppercase">{checkResult.summary.status}</strong> ·{" "}
              {checkResult.summary.violation_count} violation(s)
              {checkResult.summary.incomplete_scan ? " (incomplete scan)" : ""}
            </div>
          ) : null}
        </div>
      )}

      {preview ? (
        <div className="space-y-4">
          <h2 className="text-lg font-semibold">Cross-IDE Compatibility Matrix (In-Memory Preview)</h2>
          <div className="surface-card overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="border-b text-xs uppercase" style={{ borderColor: "var(--border-subtle)", color: "var(--text-muted)" }}>
                <tr>
                  <th className="px-4 py-3">IDE</th>
                  <th className="px-4 py-3">Control</th>
                  <th className="px-4 py-3">Status</th>
                  <th className="px-4 py-3">Detail</th>
                </tr>
              </thead>
              <tbody className="divide-y" style={{ borderColor: "var(--border-subtle)" }}>
                {preview.targets.flatMap((t) =>
                  t.compatibility.map((item, idx) => (
                    <tr key={`${t.ide}:${item.control}:${idx}`}>
                      <td className="px-4 py-2.5 font-mono text-xs font-semibold">{item.ide}</td>
                      <td className="px-4 py-2.5 font-mono text-xs">{item.control}</td>
                      <td className="px-4 py-2.5 font-mono text-xs uppercase">{item.status}</td>
                      <td className="px-4 py-2.5 text-xs">{item.detail}</td>
                    </tr>
                  )),
                )}
              </tbody>
            </table>
          </div>
        </div>
      ) : null}
    </div>
  );
}
