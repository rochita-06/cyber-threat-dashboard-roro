import { useCallback, useEffect, useState } from 'react';
import { LogUploader } from '@/components/LogUploader';
import { ThreatStats } from '@/components/ThreatStats';
import { ThreatTable } from '@/components/ThreatTable';
import { AlertPanel } from '@/components/AlertPanel';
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
    <div className="p-6 space-y-6">

      {/* Page header */}
      <div>
        <h1 className="text-2xl font-bold text-foreground">Dashboard</h1>
        <p className="text-sm text-muted-foreground">
          Real-time threat detection and analysis
        </p>

        {loadError && (
          <p className="text-sm text-destructive mt-2" role="alert">
            {loadError}
          </p>
        )}

        {metrics && (
          <p className="text-xs text-muted-foreground mt-1">
            Logs processed: {metrics.performance.logs_processed} · Avg ingest:{' '}
            {metrics.performance.avg_response_time_ms.toFixed(1)} ms · Detection
            rate: {(metrics.performance.detection_rate * 100).toFixed(2)}%
          </p>
        )}
      </div>

      {/*
        AlertPanel: shows toast-style banners for CRITICAL / HIGH alerts
        from the most recent upload only (clears after 8 s).
      */}
      <AlertPanel threats={uploadedAlerts} />

      {/*
        Top row: log uploader (left) + stat boxes and bar chart (right).
        ThreatStats receives the full merged+sorted threats list so every
        severity bucket and the timeline reflect all known threats, not just
        the last upload.  metricsTrend is passed as an override when the
        backend supplies pre-aggregated trend data.
      */}
      <div className="grid grid-cols-1 lg:grid-cols-[340px_1fr] gap-6">
        <LogUploader onAnalyze={handleAnalyze} isAnalyzing={isAnalyzing} />
        <ThreatStats
          threats={threats}
          metricsTrend={metricsTrend}
        />
      </div>

      {/*
        ThreatTable: full threat list, severity-sorted (CRITICAL first).
        Receives the same merged threats state — no separate fetch needed.
      */}
      <ThreatTable threats={threats} />
    </div>
  );
}