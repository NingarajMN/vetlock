import {
  Activity,
  FileDown,
  FileLock2,
  History,
  LayoutDashboard,
  Lock,
  Menu,
  Monitor,
  Moon,
  Play,
  Server,
  Settings,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Sun,
  X,
} from "lucide-react";
import { useState, type ReactNode } from "react";
import type { ThemeMode } from "../api/types";

export type NavSection =
  | "overview"
  | "inventory"
  | "scans"
  | "findings"
  | "policies"
  | "registry"
  | "history"
  | "guard"
  | "reports"
  | "settings";

export const NAV_ITEMS: Array<{ id: NavSection; label: string; Icon: typeof LayoutDashboard }> = [
  { id: "overview", label: "Overview", Icon: LayoutDashboard },
  { id: "inventory", label: "AI Inventory", Icon: Server },
  { id: "scans", label: "Scan Results", Icon: Activity },
  { id: "findings", label: "Findings", Icon: ShieldAlert },
  { id: "policies", label: "Policies", Icon: FileLock2 },
  { id: "registry", label: "Trust Registry", Icon: ShieldCheck },
  { id: "history", label: "Config History", Icon: History },
  { id: "guard", label: "Guard Status", Icon: Shield },
  { id: "reports", label: "Reports", Icon: FileDown },
  { id: "settings", label: "Settings", Icon: Settings },
];

export function Layout({
  active,
  onNavigate,
  urgentFindingsCount,
  scanRunning,
  onRunScan,
  theme,
  onThemeChange,
  version,
  children,
}: {
  active: NavSection;
  onNavigate: (section: NavSection) => void;
  urgentFindingsCount: number;
  scanRunning: boolean;
  onRunScan: () => void;
  theme: ThemeMode;
  onThemeChange: (mode: ThemeMode) => void;
  version: string;
  children: ReactNode;
}) {
  const [mobileOpen, setMobileOpen] = useState(false);

  const cycleTheme = () => {
    const order: ThemeMode[] = ["light", "dark", "system"];
    const next = order[(order.indexOf(theme) + 1) % order.length];
    onThemeChange(next);
  };

  const ThemeIcon = theme === "light" ? Sun : theme === "dark" ? Moon : Monitor;

  const navContent = (
    <nav aria-label="Primary navigation" className="flex flex-col gap-1 p-3">
      {NAV_ITEMS.map(({ id, label, Icon }) => {
        const isActive = id === active;
        return (
          <button
            key={id}
            type="button"
            onClick={() => {
              onNavigate(id);
              setMobileOpen(false);
            }}
            aria-current={isActive ? "page" : undefined}
            className={`flex items-center justify-between rounded-lg px-3 py-2 text-left text-sm font-medium transition-colors ${
              isActive
                ? "bg-teal-700 text-white dark:bg-teal-500 dark:text-slate-950"
                : "hover:bg-slate-200/70 dark:hover:bg-slate-800"
            }`}
          >
            <span className="flex items-center gap-2.5">
              <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
              <span>{label}</span>
            </span>
            {id === "findings" && urgentFindingsCount > 0 ? (
              <span
                className="rounded-full bg-red-600 px-2 py-0.5 text-xs font-bold text-white"
                aria-label={`${urgentFindingsCount} critical or high findings`}
              >
                {urgentFindingsCount}
              </span>
            ) : null}
          </button>
        );
      })}
    </nav>
  );

  return (
    <div className="flex min-h-screen flex-col md:flex-row">
      {/* Desktop persistent sidebar */}
      <aside
        className="hidden w-60 shrink-0 flex-col border-r md:flex"
        style={{ backgroundColor: "var(--bg-surface)", borderColor: "var(--border-subtle)" }}
      >
        <div
          className="flex items-center justify-between border-b px-4 py-3.5"
          style={{ borderColor: "var(--border-subtle)" }}
        >
          <div>
            <div className="text-base font-bold tracking-tight">VetLock</div>
            <div className="font-mono text-xs" style={{ color: "var(--text-muted)" }}>
              v{version} · Local UI
            </div>
          </div>
        </div>
        <div className="flex-1 overflow-y-auto">{navContent}</div>
      </aside>

      {/* Mobile drawer */}
      {mobileOpen ? (
        <div className="fixed inset-0 z-40 flex bg-black/50 md:hidden" onClick={() => setMobileOpen(false)}>
          <aside
            className="flex h-full w-64 flex-col shadow-xl"
            style={{ backgroundColor: "var(--bg-surface)" }}
            onClick={(e) => e.stopPropagation()}
          >
            <div
              className="flex items-center justify-between border-b px-4 py-3"
              style={{ borderColor: "var(--border-subtle)" }}
            >
              <span className="font-bold">VetLock v{version}</span>
              <button
                type="button"
                aria-label="Close navigation menu"
                className="btn-secondary p-1"
                onClick={() => setMobileOpen(false)}
              >
                <X className="h-4 w-4" aria-hidden="true" />
              </button>
            </div>
            <div className="flex-1 overflow-y-auto">{navContent}</div>
          </aside>
        </div>
      ) : null}

      {/* Main area */}
      <div className="flex min-w-0 flex-1 flex-col">
        <header
          className="sticky top-0 z-20 flex flex-wrap items-center justify-between gap-3 border-b px-4 py-3"
          style={{ backgroundColor: "var(--bg-surface)", borderColor: "var(--border-subtle)" }}
        >
          <div className="flex items-center gap-3">
            <button
              type="button"
              aria-label="Open navigation menu"
              className="btn-secondary p-1.5 md:hidden"
              onClick={() => setMobileOpen(true)}
            >
              <Menu className="h-4 w-4" aria-hidden="true" />
            </button>
            <button
              type="button"
              onClick={() => onNavigate("settings")}
              className="inline-flex items-center gap-1.5 rounded-full border border-teal-500/40 bg-teal-50 px-3 py-1 text-xs font-semibold text-teal-900 dark:bg-teal-950/60 dark:text-teal-200"
              title="100% local loopback server; zero telemetry and zero external network calls"
            >
              <Lock className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Offline Mode · Local Only</span>
            </button>
          </div>

          <div className="flex items-center gap-2">
            <button
              type="button"
              className="btn-primary inline-flex items-center gap-1.5 text-sm"
              disabled={scanRunning}
              onClick={onRunScan}
            >
              <Play className="h-4 w-4" aria-hidden="true" />
              <span>{scanRunning ? "Scanning..." : "Run Offline Scan"}</span>
            </button>
            <button
              type="button"
              className="btn-secondary inline-flex items-center gap-1.5 text-xs"
              onClick={cycleTheme}
              aria-label={`Switch theme (current: ${theme})`}
              title={`Theme: ${theme}`}
            >
              <ThemeIcon className="h-4 w-4" aria-hidden="true" />
              <span className="capitalize">{theme}</span>
            </button>
          </div>
        </header>

        <main className="mx-auto w-full max-w-7xl flex-1 p-4 md:p-6">{children}</main>
      </div>
    </div>
  );
}
