import { AlertTriangle, Circle, Info, OctagonAlert, ShieldAlert } from "lucide-react";
import type { Severity } from "../api/types";

const CONFIG: Record<
  Severity | "unrated",
  { label: string; classes: string; Icon: typeof ShieldAlert }
> = {
  critical: {
    label: "CRITICAL",
    classes: "bg-red-100 text-red-900 border-red-300 dark:bg-red-950 dark:text-red-200 dark:border-red-800",
    Icon: ShieldAlert,
  },
  high: {
    label: "HIGH",
    classes: "bg-orange-100 text-orange-900 border-orange-300 dark:bg-orange-950 dark:text-orange-200 dark:border-orange-800",
    Icon: OctagonAlert,
  },
  medium: {
    label: "MEDIUM",
    classes: "bg-amber-100 text-amber-900 border-amber-300 dark:bg-amber-950 dark:text-amber-200 dark:border-amber-800",
    Icon: AlertTriangle,
  },
  low: {
    label: "LOW",
    classes: "bg-sky-100 text-sky-900 border-sky-300 dark:bg-sky-950 dark:text-sky-200 dark:border-sky-800",
    Icon: Info,
  },
  info: {
    label: "INFO",
    classes: "bg-slate-100 text-slate-800 border-slate-300 dark:bg-slate-800 dark:text-slate-200 dark:border-slate-600",
    Icon: Circle,
  },
  unrated: {
    label: "UNRATED (U)",
    classes: "bg-slate-100 text-slate-800 border-slate-300 dark:bg-slate-800 dark:text-slate-200 dark:border-slate-600",
    Icon: Circle,
  },
};

export function SeverityBadge({ severity }: { severity: Severity | "unrated" }) {
  const { label, classes, Icon } = CONFIG[severity] ?? CONFIG.info;
  return (
    <span
      className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-xs font-semibold ${classes}`}
    >
      <Icon className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
      <span>{label}</span>
    </span>
  );
}
