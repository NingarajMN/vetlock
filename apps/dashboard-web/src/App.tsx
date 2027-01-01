import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { apiFetch } from "./api/client";
import type { HealthResponse, OverviewResponse, ThemeMode } from "./api/types";
import { Layout, type NavSection } from "./components/Layout";
import { FindingsPage } from "./pages/FindingsPage";
import { GuardPage } from "./pages/GuardPage";
import { HistoryPage } from "./pages/HistoryPage";
import { InventoryPage } from "./pages/InventoryPage";
import { OverviewPage } from "./pages/OverviewPage";
import { PoliciesPage } from "./pages/PoliciesPage";
import { RegistryPage } from "./pages/RegistryPage";
import { ReportsPage } from "./pages/ReportsPage";
import { ScansPage } from "./pages/ScansPage";
import { SettingsPage } from "./pages/SettingsPage";

function applyTheme(mode: ThemeMode) {
  const prefersDark =
    typeof window !== "undefined" &&
    typeof window.matchMedia === "function" &&
    window.matchMedia("(prefers-color-scheme: dark)").matches;
  const dark = mode === "dark" || (mode === "system" && prefersDark);
  document.documentElement.classList.toggle("dark", dark);
}

export function App() {
  const queryClient = useQueryClient();
  const [section, setSection] = useState<NavSection>("overview");
  const [selectedScanId, setSelectedScanId] = useState<number | null>(null);
  const [theme, setTheme] = useState<ThemeMode>("system");

  useEffect(() => {
    applyTheme(theme);
  }, [theme]);

  const healthQuery = useQuery({
    queryKey: ["health"],
    queryFn: () => apiFetch<HealthResponse>("/api/v1/health"),
  });

  const overviewQuery = useQuery({
    queryKey: ["overview"],
    queryFn: () => apiFetch<OverviewResponse>("/api/v1/overview"),
  });

  const runScanMutation = useMutation({
    mutationFn: () =>
      apiFetch<{ scan_id: number; status: string }>("/api/v1/scans", {
        method: "POST",
        body: JSON.stringify({ include_configs: true, include_skills: true, include_pins: true }),
      }),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ["overview"] });
      void queryClient.invalidateQueries({ queryKey: ["scans"] });
      void queryClient.invalidateQueries({ queryKey: ["findings"] });
      void queryClient.invalidateQueries({ queryKey: ["history"] });
    },
  });

  const urgentCount = overviewQuery.data
    ? overviewQuery.data.findings_by_severity.critical + overviewQuery.data.findings_by_severity.high
    : 0;
  const scanRunning = runScanMutation.isPending || Boolean(overviewQuery.data?.scan_running);

  return (
    <Layout
      active={section}
      onNavigate={(next) => {
        setSection(next);
        if (next !== "findings") setSelectedScanId(null);
      }}
      urgentFindingsCount={urgentCount}
      scanRunning={scanRunning}
      onRunScan={() => runScanMutation.mutate()}
      theme={theme}
      onThemeChange={setTheme}
      version={healthQuery.data?.vetlock_version ?? "1.3.0"}
    >
      {section === "overview" && (
        <OverviewPage
          onRunScan={() => runScanMutation.mutate()}
          scanRunning={scanRunning}
          onNavigate={setSection}
        />
      )}
      {section === "inventory" && <InventoryPage />}
      {section === "scans" && (
        <ScansPage
          onSelectScan={(id) => {
            setSelectedScanId(id);
            setSection("findings");
          }}
        />
      )}
      {section === "findings" && <FindingsPage scanId={selectedScanId} />}
      {section === "policies" && <PoliciesPage />}
      {section === "registry" && <RegistryPage />}
      {section === "history" && <HistoryPage />}
      {section === "guard" && <GuardPage />}
      {section === "reports" && <ReportsPage />}
      {section === "settings" && <SettingsPage theme={theme} onThemeChange={setTheme} />}
    </Layout>
  );
}
