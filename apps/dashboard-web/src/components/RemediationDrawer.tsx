import { Copy, Check, X } from "lucide-react";
import { useEffect, useState } from "react";
import type { FindingItem } from "../api/types";
import { SeverityBadge } from "./SeverityBadge";

export function RemediationDrawer({
  finding,
  onClose,
}: {
  finding: FindingItem | null;
  onClose: () => void;
}) {
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    if (!finding) return;
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [finding, onClose]);

  if (!finding) return null;

  const cliCmd = `vetlock explain ${finding.rule_id}`;

  const copyCmd = async () => {
    try {
      await navigator.clipboard.writeText(cliCmd);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1800);
    } catch {
      setCopied(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex justify-end bg-black/50" onClick={onClose}>
      <div
        role="dialog"
        aria-modal="true"
        aria-label={`Finding ${finding.rule_id} details`}
        className="flex h-full w-full max-w-xl flex-col overflow-y-auto p-6 shadow-2xl"
        style={{ backgroundColor: "var(--bg-surface)", borderLeft: "1px solid var(--border-subtle)" }}
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-start justify-between gap-4 border-b pb-4" style={{ borderColor: "var(--border-subtle)" }}>
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-mono text-sm font-bold">{finding.rule_id}</span>
              <SeverityBadge severity={finding.severity} />
            </div>
            <h2 className="mt-1 text-lg font-semibold">
              {finding.rule?.name ?? finding.rule_id}
            </h2>
          </div>
          <button
            type="button"
            aria-label="Close finding details"
            className="btn-secondary p-1.5"
            onClick={onClose}
          >
            <X className="h-4 w-4" aria-hidden="true" />
          </button>
        </div>

        <div className="mt-5 space-y-5 text-sm">
          <div>
            <h3 className="text-xs font-semibold uppercase tracking-wide" style={{ color: "var(--text-muted)" }}>
              Message
            </h3>
            <p className="mt-1">{finding.message}</p>
          </div>

          <dl className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div className="surface-card p-3">
              <dt className="text-xs" style={{ color: "var(--text-muted)" }}>Target</dt>
              <dd className="mt-1 font-mono text-xs break-all">{finding.target_key}</dd>
            </div>
            <div className="surface-card p-3">
              <dt className="text-xs" style={{ color: "var(--text-muted)" }}>Fingerprint</dt>
              <dd className="mt-1 font-mono text-xs">{finding.fingerprint}</dd>
            </div>
            {finding.tool ? (
              <div className="surface-card p-3">
                <dt className="text-xs" style={{ color: "var(--text-muted)" }}>Tool</dt>
                <dd className="mt-1 font-mono text-xs">{finding.tool}</dd>
              </div>
            ) : null}
            {finding.source ? (
              <div className="surface-card p-3 sm:col-span-2">
                <dt className="text-xs" style={{ color: "var(--text-muted)" }}>Source Path</dt>
                <dd className="mt-1 font-mono text-xs break-all">{finding.source}</dd>
              </div>
            ) : null}
          </dl>

          {finding.evidence ? (
            <div>
              <h3 className="text-xs font-semibold uppercase tracking-wide" style={{ color: "var(--text-muted)" }}>
                Redacted Evidence
              </h3>
              <pre
                className="mt-1 overflow-x-auto rounded-lg p-3 font-mono text-xs"
                style={{ backgroundColor: "var(--bg-elevated)" }}
              >
                {finding.evidence}
              </pre>
            </div>
          ) : null}

          <div className="rounded-lg border border-teal-500/40 bg-teal-50/70 p-4 dark:bg-teal-950/40">
            <h3 className="text-xs font-semibold uppercase tracking-wide">Recommended Remediation</h3>
            <p className="mt-1.5 leading-relaxed">
              {finding.rule?.remediation ??
                "Review the flagged configuration or tool definition and run 'vetlock explain' for details."}
            </p>
          </div>

          <div>
            <h3 className="text-xs font-semibold uppercase tracking-wide" style={{ color: "var(--text-muted)" }}>
              CLI Reproduction
            </h3>
            <div
              className="mt-1 flex items-center justify-between gap-2 rounded-lg p-2.5 font-mono text-xs"
              style={{ backgroundColor: "var(--bg-elevated)" }}
            >
              <code>{cliCmd}</code>
              <button
                type="button"
                className="btn-secondary inline-flex items-center gap-1 px-2 py-1 text-xs"
                onClick={copyCmd}
              >
                {copied ? <Check className="h-3.5 w-3.5" aria-hidden="true" /> : <Copy className="h-3.5 w-3.5" aria-hidden="true" />}
                {copied ? "Copied" : "Copy"}
              </button>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
