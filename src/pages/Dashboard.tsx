import { useCallback, useEffect, useState } from 'react';
import { LogUploader } from '@/components/LogUploader';
import { ThreatStats } from '@/components/ThreatStats';
import { ThreatTable } from '@/components/ThreatTable';
import { AlertPanel } from '@/components/AlertPanel';
import { PostureHero } from '@/components/PostureHero';
import { SeverityKpis } from '@/components/SeverityKpis';
import {
  fetchAlertsAsThreats,
  fetchMetrics,
  fetchThreatsList,
  mergeThreatViews,
  uploadLogs,
  mapAlertRow,
  type MetricsPayload,
} from '@/api/client';
import type { LogRecord, ThreatEvent } from '@/utils/threatAnalyzer';

// ── Severity sort helper ──────────────────────────────────────────────────────
const SEVERITY_ORDER: Record<string, number> = {
  CRITICAL: 0,
  HIGH: 1,
  MEDIUM: 2,
  LOW: 3,
};

function sortBySeverity(arr: ThreatEvent[]): ThreatEvent[] {
  return [...arr].sort(
    (a, b) =>
      (SEVERITY_ORDER[(a.severity || '').toUpperCase()] ?? 4) -
      (SEVERITY_ORDER[(b.severity || '').toUpperCase()] ?? 4)
  );
}

// ── Dashboard ─────────────────────────────────────────────────────────────────
export default function Dashboard() {
  // All threats (DB + uploaded), severity-sorted — feeds ThreatTable + ThreatStats
  const [threats, setThreats] = useState<ThreatEvent[]>([]);

  // Only the alerts returned from the most recent log upload — feeds AlertPanel
  const [uploadedAlerts, setUploadedAlerts] = useState<ThreatEvent[]>([]);

  const [isAnalyzing, setIsAnalyzing] = useState(false);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [metrics, setMetrics] = useState<MetricsPayload | null>(null);

  // ── Initial data load ──────────────────────────────────────────────────────
  const refreshData = useCallback(async () => {
    setLoadError(null);
    try {
      const [tList, aList, m] = await Promise.all([
        fetchThreatsList(),
        fetchAlertsAsThreats(),
        fetchMetrics().catch(() => null),
      ]);
      // Merge DB threats + existing alerts, then sort by severity
      setThreats(sortBySeverity(mergeThreatViews(tList, aList)));
      if (m) setMetrics(m);
    } catch (e) {
      setLoadError(
        e instanceof Error ? e.message : 'Failed to load dashboard data'
      );
    }
  }, []);

  useEffect(() => {
    refreshData();
  }, [refreshData]);

  // ── Log upload + analysis ──────────────────────────────────────────────────
  const handleAnalyze = async (logs: LogRecord[]) => {
    setIsAnalyzing(true);
    setLoadError(null);
    try {
      const result = await uploadLogs(logs);
      const freshAlerts: ThreatEvent[] = result.alerts.map(mapAlertRow);

      // AlertPanel: only the freshly detected alerts
      setUploadedAlerts(freshAlerts);

      // ThreatTable + ThreatStats: merge fresh alerts into global list,
      // deduplicate by id, then re-sort by severity so CRITICAL rows appear first
      setThreats(prev => {
        const existingIds = new Set(freshAlerts.map(f => f.id));
        const deduped = [
          ...freshAlerts,
          ...prev.filter(p => !existingIds.has(p.id)),
        ];
        return sortBySeverity(deduped);
      });

      const m = await fetchMetrics().catch(() => null);
      if (m) setMetrics(m);
    } catch (e) {
      setLoadError(e instanceof Error ? e.message : 'Upload failed');
    } finally {
      setIsAnalyzing(false);
    }
  };

  // ── metricsTrend for the bar chart ─────────────────────────────────────────
  const metricsTrend =
    metrics?.threat_trends?.map(r => ({
      day: r.label || r.date,
      critical: r.critical,
      high: r.high,
      medium: r.medium,
      low: r.low,
    })) ?? undefined;

  // ── Render ─────────────────────────────────────────────────────────────────
  return (
    <div className="space-y-6 p-4 md:p-6">

      {/* Page header */}
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-foreground">Threat Dashboard</h1>
          <p className="text-sm text-muted-foreground">
            Real-time threat detection, correlation &amp; analysis
          </p>
        </div>
        {metrics && (
          <p className="text-xs text-muted-foreground">
            Detection rate:{' '}
            <span className="font-semibold text-foreground">
              {(metrics.performance.detection_rate * 100).toFixed(1)}%
            </span>
          </p>
        )}
      </div>

      {loadError && (
        <p className="rounded-lg border border-destructive/30 bg-destructive/10 px-4 py-2 text-sm text-destructive" role="alert">
          {loadError}
        </p>
      )}

      {/* Posture hero — "are we under attack right now" */}
      <PostureHero
        threats={threats}
        logsProcessed={metrics?.performance.logs_processed ?? 0}
        avgResponseMs={metrics ? Math.round(metrics.performance.avg_response_time_ms) : undefined}
      />

      {/* Fresh-upload alert banners (CRITICAL / HIGH), auto-clear after 8 s */}
      <AlertPanel threats={uploadedAlerts} />

      {/* Severity KPI row */}
      <SeverityKpis threats={threats} />

      {/* Log uploader (left) + charts (right) */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-[340px_1fr]">
        <LogUploader onAnalyze={handleAnalyze} isAnalyzing={isAnalyzing} />
        <ThreatStats threats={threats} metricsTrend={metricsTrend} showStatBoxes={false} />
      </div>

      {/* Full threat intelligence table, severity-sorted */}
      <ThreatTable threats={threats} />
    </div>
  );
}