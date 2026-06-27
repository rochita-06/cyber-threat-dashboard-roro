import { analyzeLogs, getSampleLogs, type ThreatEvent, type LogRecord } from '@/utils/threatAnalyzer';
import type { ApiResult } from '@/utils/mockApiService';

export const API_BASE = import.meta.env.VITE_API_URL ?? 'http://localhost:8000';

async function parseJson<T>(res: Response): Promise<T> {
  if (!res.ok) {
    const text = await res.text();
    throw new Error(text || res.statusText);
  }
  return res.json() as Promise<T>;
}

function mapSeverity(raw: string | undefined): ThreatEvent['severity'] {
  const s = (raw || 'MEDIUM').toUpperCase();
  if (s === 'CRITICAL' || s === 'HIGH' || s === 'MEDIUM' || s === 'LOW') return s;
  return 'MEDIUM';
}

export interface BackendThreatRow {
  id: string;
  type?: string;
  severity?: string;
  risk_score?: number;
  description?: string;
  timestamp?: string;
  iocs?: string[];
  source_ip?: string;
  target?: string;
  feed_source?: string;
}

export function mapThreatRow(t: BackendThreatRow): ThreatEvent {
  const score = typeof t.risk_score === 'number' ? t.risk_score : 50;
  return {
    id: String(t.id),
    severity: mapSeverity(t.severity),
    title: (t.description || t.type || 'Threat').slice(0, 200),
    description: t.description || '',
    category: t.type || 'Threat',
    detectionMethod: 'Threat Intelligence Feed',
    threatScore: score,
    timestamp: t.timestamp || new Date().toISOString(),
    iocs: t.iocs?.length ? t.iocs : (t.source_ip ? [t.source_ip] : []),
    apiResults: [] as ApiResult[],
    affectedAssets: [t.target, t.source_ip].filter(Boolean) as string[],
    recommendedActions: t.feed_source
      ? [`Review feed: ${t.feed_source}`, 'Validate IOCs and apply containment']
      : ['Review IOC and apply playbook'],
    relatedLogs: [],
  };
}

type BackendAlert = {
  id?: string
  message?: string
  title?: string
  description?: string
  severity?: string
  correlation_type?: string
  category?: string
  source?: string
  detectionMethod?: string
  risk_score?: number
  threatScore?: number
  timestamp?: string
  iocs?: string[]
  status?: string
  indicator?: string
  suggested_action?: string
  log_id?: string
  affected_users?: number
}

export function mapAlertRow(a: BackendAlert): ThreatEvent {
  const score = Number(a.risk_score ?? a.threatScore ?? 0);

  return {
    id: a.id ?? crypto.randomUUID(),
    title: a.message ?? a.title ?? 'Unknown threat',
    description: a.message ?? a.description ?? '',
    severity: mapSeverity(a.severity),
    category: (a.correlation_type ?? a.category ?? 'unknown').replace(/_/g, ' '),
    detectionMethod: a.source ?? a.detectionMethod ?? 'Correlation Engine',
    threatScore: score,
    timestamp: a.timestamp ?? new Date().toISOString(),
    iocs: Array.isArray(a.iocs) ? a.iocs : [],
    apiResults: [],
    affectedAssets: [],
    recommendedActions: a.suggested_action ? [a.suggested_action] : [],
    relatedLogs: [],
  };
}
 

/** Fetch detected threats from the backend; fall back to local analysis when offline. */
export async function fetchThreatsList(): Promise<ThreatEvent[]> {
  try {
    const res = await fetch(`${API_BASE}/threats`);
    if (res.ok) {
      const rows = (await res.json()) as ThreatEvent[];
      if (Array.isArray(rows) && rows.length) return rows;
    }
  } catch {
    /* backend offline — fall through to local analysis */
  }
  return analyzeLogs(getSampleLogs());
}

export async function fetchAlertsAsThreats(): Promise<ThreatEvent[]> {
  try {
    const res = await fetch(`${API_BASE}/alerts`);
    if (res.ok) {
      const data = await res.json();
      return (data.alerts || []).map(mapAlertRow);
    }
  } catch {
    /* offline */
  }
  return [];
}

export async function fetchLogs(): Promise<unknown[]> {
  const res = await fetch(`${API_BASE}/logs?limit=200`);
  const data = await parseJson<{ logs: unknown[] }>(res);
  return data.logs || [];
}

export interface MetricsPayload {
  threat_trends: { date: string; label: string; critical: number; high: number; medium: number; low: number }[];
  threat_distribution: { ip: number; domain: number; malware: number };
  risk_levels: Record<string, number>;
  performance: {
    logs_processed: number;
    detection_rate: number;
    avg_response_time_ms: number;
    ingest_operations: number;
  };
}

export async function fetchMetrics(): Promise<MetricsPayload> {
  // Backend-first: real metrics from persisted threats + ingested log count.
  try {
    const res = await fetch(`${API_BASE}/metrics`);
    if (res.ok) {
      const m = (await res.json()) as MetricsPayload;
      if (m?.performance?.logs_processed) return m;
    }
  } catch {
    /* offline — fall through to local computation */
  }

  const sampleLogs = getSampleLogs();
  const threats = await analyzeLogs(sampleLogs);

  const riskLevels = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
  for (const t of threats) {
    riskLevels[t.severity as keyof typeof riskLevels] = (riskLevels[t.severity as keyof typeof riskLevels] || 0) + 1;
  }

  return {
    threat_trends: [{ date: new Date().toISOString().split('T')[0], label: 'Overall', critical: riskLevels.CRITICAL, high: riskLevels.HIGH, medium: riskLevels.MEDIUM, low: riskLevels.LOW }],
    threat_distribution: { ip: threats.filter(t => t.category.includes('Brute')).length, domain: 1, malware: 2 },
    risk_levels: riskLevels as Record<string, number>,
    performance: {
      logs_processed: sampleLogs.length,
      detection_rate: threats.length / (sampleLogs.length || 1),
      avg_response_time_ms: 45,
      ingest_operations: 1
    }
  };
}

export async function uploadLogs(logs: LogRecord[]) {
  // Backend-first: real server-side ingestion + live intel correlation + persistence.
  try {
    const res = await fetch(`${API_BASE}/ingest`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ logs }),
    });
    if (res.ok) return await res.json();
  } catch {
    /* backend offline — fall back to local in-browser analysis */
  }

  const threats = await analyzeLogs(logs);
  return {
    message: "Logs analyzed locally (backend offline)",
    ingested: logs.length,
    alerts_created: threats.length,
    response_time_ms: 45,
    alerts: threats.map((t) => ({
      id: t.id,
      message: t.title,
      description: t.description,
      severity: t.severity,
      correlation_type: t.category,
      detectionMethod: t.detectionMethod,
      risk_score: t.threatScore,
      timestamp: t.timestamp,
      iocs: t.iocs,
      suggested_action: t.recommendedActions?.[0]
    }))
  };
}

/** Merge threat intel rows and correlation alerts into one sorted list (by score). */
export function mergeThreatViews(threats: ThreatEvent[], fromAlerts: ThreatEvent[]): ThreatEvent[] {
  const byId = new Map<string, ThreatEvent>();
  for (const t of threats) byId.set(t.id, t);
  for (const a of fromAlerts) {
    if (!byId.has(a.id)) byId.set(a.id, a);
  }
  return Array.from(byId.values()).sort((a, b) => b.threatScore - a.threatScore);
}
