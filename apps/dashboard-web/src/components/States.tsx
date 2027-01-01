import { AlertTriangle, RefreshCw } from "lucide-react";
import type { ReactNode } from "react";
import { ApiError } from "../api/client";
import type { CoverageStats } from "../api/types";

export function LoadingSkeleton({ rows = 4 }: { rows?: number }) {
  return (
    <div className="space-y-3" aria-busy="true" aria-label="Loading content">
      {Array.from({ length: rows }).map((_, idx) => (
        <div
          key={idx}
          className="h-12 w-full animate-pulse rounded-lg"
          style={{ backgroundColor: "var(--bg-elevated)" }}
        />
      ))}
    </div>
  );
}

export function EmptyState({
  title,
  description,
  action,
}: {
  title: string;
  description: string;
  action?: ReactNode;
}) {
  return (
    <div className="surface-card flex flex-col items-center justify-center p-10 text-center">
      <h3 className="text-base font-semibold">{title}</h3>
      <p className="mt-2 max-w-lg text-sm" style={{ color: "var(--text-muted)" }}>
        {description}
      </p>
      {action ? <div className="mt-5 flex flex-wrap gap-3">{action}</div> : null}
    </div>
  );
}

export function ErrorAlert({ error, onRetry }: { error: unknown; onRetry?: () => void }) {
  const message = error instanceof Error ? error.message : "An unexpected error occurred.";
  const remediation = error instanceof ApiError ? error.remediation : "";
  return (
    <div
      role="alert"
      className="rounded-lg border border-red-300 bg-red-50 p-4 text-sm text-red-900 dark:border-red-800 dark:bg-red-950/60 dark:text-red-200"
    >
      <div className="flex items-start justify-between gap-4">
        <div>
          <p className="font-semibold">{message}</p>
          {remediation ? <p className="mt-1 opacity-90">{remediation}</p> : null}
        </div>
        {onRetry ? (
          <button type="button" className="btn-secondary inline-flex items-center gap-1.5 text-xs" onClick={onRetry}>
            <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
            Retry
          </button>
        ) : null}
      </div>
    </div>
  );
}

export function IncompleteScanBanner({
  coverage,
  errorCount,
  failureCodes,
}: {
  coverage: CoverageStats | null;
  errorCount: number;
  failureCodes: string[];
}) {
  return (
    <div
      role="status"
      className="flex items-start gap-3 rounded-lg border border-amber-400 bg-amber-50 p-4 text-sm text-amber-950 dark:border-amber-700 dark:bg-amber-950/60 dark:text-amber-100"
    >
      <AlertTriangle className="mt-0.5 h-5 w-5 shrink-0" aria-hidden="true" />
      <div>
        <p className="font-semibold">
          Incomplete Scan ({errorCount} target error{errorCount === 1 ? "" : "s"})
        </p>
        <p className="mt-1">
          Do not treat zero findings as a clean bill of health while targets failed to load.
          {coverage
            ? ` Failed: ${coverage.configs_failed} config(s), ${coverage.schemas_failed} schema(s), ${coverage.skills_failed} skill(s).`
            : ""}
          {failureCodes.length > 0 ? ` Failure codes: ${failureCodes.join(", ")}.` : ""}
        </p>
      </div>
    </div>
  );
}
