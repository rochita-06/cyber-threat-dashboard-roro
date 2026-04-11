import { useState } from 'react';
import {
  ChevronDown, ChevronUp, ExternalLink, Shield,
  AlertTriangle, AlertOctagon, Info, Loader2,
} from 'lucide-react';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import type { ThreatEvent } from '@/utils/threatAnalyzer';

// ── Types ─────────────────────────────────────────────────────────────────────

interface EnrichmentResult {
  value: string;
  type: string;
  risk_score?: number;
  confidence?: number;
  severity?: string;
  country?: string;
  city?: string;
  isp?: string;
  abuse_reports?: number;
  vt_malicious?: number;
  threat_type?: string;
  first_seen?: string;
  categories?: string[];
  sources?: string[];
  whois?: { registrar?: string; asn?: string };
  file_info?: { detections?: string; family?: string };
}

// Real alert shape returned by backend process_logs / correlate_log
interface BackendAlert extends ThreatEvent {
  message?: string;
  indicator?: string;       // the matched IOC value (ip/domain/hash)
  source?: string;          // feed source e.g. "Threat Intel", "Correlation Engine"
  suggested_action?: string;// from log_processor.suggested_action()
  correlation_type?: string;// "malicious_ip" | "phishing_domain" | "malware_hash" | "brute_force"
  log_id?: string;          // id of the originating log
  risk_score?: number;      // raw numeric score from backend
  affected_users?: string[];// only on brute_force alerts
  status?: string;          // "active" | "resolved"
}

interface ThreatTableProps {
  threats: ThreatEvent[];
}

// ── Helpers ───────────────────────────────────────────────────────────────────

function classifyIOC(ioc: string): 'IP' | 'Domain' | 'Hash' | 'URL' {
  if (/^\d{1,3}(\.\d{1,3}){3}(\/\d+)?$/.test(ioc)) return 'IP';
  if (/^[a-f0-9]{32,}$/i.test(ioc))                  return 'Hash';
  if (/^https?:\/\//i.test(ioc))                      return 'URL';
  return 'Domain';
}

const IOC_PILL: Record<string, string> = {
  IP:     'bg-red-50 text-red-700 border border-red-200 font-mono',
  Domain: 'bg-purple-50 text-purple-700 border border-purple-200 font-mono',
  Hash:   'bg-gray-100 text-gray-700 border border-gray-200 font-mono',
  URL:    'bg-blue-50 text-blue-700 border border-blue-200 font-mono',
};

const IOC_LABEL: Record<string, string> = {
  IP:     'text-red-500',
  Domain: 'text-purple-500',
  Hash:   'text-gray-500',
  URL:    'text-blue-500',
};

function severityBadgeClass(s: string) {
  switch ((s || '').toUpperCase()) {
    case 'CRITICAL': return 'bg-red-100 text-red-700 border-red-300';
    case 'HIGH':     return 'bg-orange-100 text-orange-700 border-orange-300';
    case 'MEDIUM':   return 'bg-yellow-100 text-yellow-700 border-yellow-300';
    default:         return 'bg-blue-100 text-blue-700 border-blue-300';
  }
}

function SeverityIcon({ s }: { s: string }) {
  const cls = 'h-4 w-4 shrink-0';
  if ((s || '').toUpperCase() === 'CRITICAL') return <AlertOctagon className={`${cls} text-red-600`} />;
  if ((s || '').toUpperCase() === 'HIGH')     return <AlertTriangle className={`${cls} text-orange-500`} />;
  if ((s || '').toUpperCase() === 'MEDIUM')   return <Info className={`${cls} text-yellow-500`} />;
  return <Shield className={`${cls} text-blue-400`} />;
}

function ScoreBar({ score }: { score: number }) {
  const color = score >= 85 ? 'bg-red-500' : score >= 70 ? 'bg-orange-400' : 'bg-yellow-400';
  return (
    <div className="flex items-center gap-2 w-28">
      <div className="h-2 flex-1 rounded-full bg-muted overflow-hidden">
        <div className={`h-full rounded-full ${color}`} style={{ width: `${score}%` }} />
      </div>
      <span className="text-xs font-semibold w-6 text-right">{score.toFixed(0)}</span>
    </div>
  );
}

// Map backend correlation_type → human-readable label
function correlationLabel(type: string): string {
  switch (type) {
    case 'malicious_ip':    return 'Malicious IP match';
    case 'phishing_domain': return 'Phishing / malicious domain match';
    case 'malware_hash':    return 'Known malware hash match';
    case 'brute_force':     return 'Brute-force login detection';
    default:                return type.replace(/_/g, ' ');
  }
}

// Build recommended actions using real backend fields
function getRecommendations(threat: BackendAlert): string[] {
  const recs: string[] = [];

  // 1. Backend's own suggested_action (from log_processor.suggested_action())
  if (threat.suggested_action) {
    recs.push(threat.suggested_action);
  }

  const ct = (threat.correlation_type || threat.detectionMethod || '').toLowerCase();

  if (ct.includes('brute')) {
    recs.push('Enable account lockout and enforce MFA on all affected accounts');
    recs.push('Rate-limit or null-route source IP at the perimeter firewall');
    if (threat.affected_users?.length) {
      recs.push(`Rotate credentials for: ${threat.affected_users.join(', ')}`);
    }
  }
  if (ct.includes('malicious_ip') || (ct.includes('ip') && !ct.includes('brute'))) {
    recs.push('Add IP to blocklist across all perimeter controls immediately');
    recs.push('Search SIEM for all connections to/from this IP over the last 30 days');
  }
  if (ct.includes('malware') || ct.includes('hash')) {
    recs.push('Isolate affected host from the network and run a full EDR scan');
    recs.push('Block hash in all endpoint protection and AV tools');
  }
  if (ct.includes('phish') || ct.includes('domain')) {
    recs.push('Sinkhole or null-route the malicious domain at DNS level');
    recs.push('Alert users who resolved this domain and check for credential theft');
  }
  if (ct.includes('intelligence') || ct.includes('feed')) {
    recs.push('Validate IOC in MISP / VirusTotal before applying containment');
  }
  if (recs.length === 0) {
    recs.push('Investigate alert in SIEM for additional context');
    recs.push('Escalate to Tier-2 analyst if suspicious activity persists');
  }

  return [...new Set(recs)].slice(0, 4);
}

// ── Live Enrichment card (calls POST /enrichment/analyze) ─────────────────────

function EnrichmentCard({ ioc }: { ioc: string }) {
  const type = classifyIOC(ioc);
  const [data, setData]     = useState<EnrichmentResult | null>(null);
  const [loading, setLoading] = useState(false);
  const [fetched, setFetched] = useState(false);

  const enrich = async () => {
    if (fetched) return;
    setLoading(true);
    try {
      const res = await fetch('/enrichment/analyze', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ value: ioc, type }),
      });
      setData(res.ok ? await res.json() : { value: ioc, type, threat_type: 'Enrichment unavailable' });
    } catch {
      setData({ value: ioc, type, threat_type: 'Enrichment unavailable' });
    } finally {
      setLoading(false);
      setFetched(true);
    }
  };

  return (
    <div className="rounded border border-border bg-background p-2.5 space-y-1.5">
      {/* IOC header row */}
      <div className="flex items-center justify-between gap-2 flex-wrap">
        <span className={`text-xs px-1.5 py-0.5 rounded ${IOC_PILL[type]}`}>{ioc}</span>
        <span className={`text-[10px] font-semibold uppercase ${IOC_LABEL[type]}`}>{type}</span>
        {!fetched && !loading && (
          <Button variant="ghost" size="sm" className="h-5 text-[10px] px-2 py-0 ml-auto" onClick={enrich}>
            Enrich ↗
          </Button>
        )}
        {loading && <Loader2 className="h-3 w-3 animate-spin text-muted-foreground ml-auto" />}
      </div>

      {/* Enrichment data grid — shown after fetch */}
      {data && (
        <div className="grid grid-cols-2 gap-x-3 gap-y-0.5 text-xs pt-1 border-t border-border">
          {data.risk_score != null && <>
            <span className="text-muted-foreground">Risk score</span>
            <span className={`font-semibold ${data.risk_score >= 80 ? 'text-red-600' : data.risk_score >= 60 ? 'text-orange-500' : 'text-yellow-600'}`}>
              {data.risk_score} / 100
            </span>
          </>}
          {data.threat_type && <>
            <span className="text-muted-foreground">Threat type</span>
            <span>{data.threat_type}</span>
          </>}
          {data.country && <>
            <span className="text-muted-foreground">Location</span>
            <span>{data.country}{data.city ? `, ${data.city}` : ''}</span>
          </>}
          {data.isp && <>
            <span className="text-muted-foreground">ISP / Org</span>
            <span className="truncate">{data.isp}</span>
          </>}
          {data.abuse_reports != null && <>
            <span className="text-muted-foreground">Abuse reports</span>
            <span>{data.abuse_reports}</span>
          </>}
          {data.vt_malicious != null && <>
            <span className="text-muted-foreground">VT detections</span>
            <span>{data.vt_malicious} engines flagged</span>
          </>}
          {data.file_info?.family && <>
            <span className="text-muted-foreground">Malware family</span>
            <span className="font-semibold text-red-600">{data.file_info.family}</span>
          </>}
          {data.file_info?.detections && <>
            <span className="text-muted-foreground">Detections</span>
            <span>{data.file_info.detections}</span>
          </>}
          {data.first_seen && <>
            <span className="text-muted-foreground">First seen</span>
            <span>{data.first_seen}</span>
          </>}
          {data.whois?.asn && <>
            <span className="text-muted-foreground">ASN</span>
            <span>{data.whois.asn}</span>
          </>}
          {data.whois?.registrar && <>
            <span className="text-muted-foreground">Registrar</span>
            <span className="truncate">{data.whois.registrar}</span>
          </>}
          {data.categories?.length ? <>
            <span className="text-muted-foreground">Categories</span>
            <span>{data.categories.join(', ')}</span>
          </> : null}
          {data.sources?.length ? <>
            <span className="text-muted-foreground">Sources</span>
            <span>{data.sources.join(', ')}</span>
          </> : null}
        </div>
      )}
    </div>
  );
}

// ── Detail Panel ──────────────────────────────────────────────────────────────

function DetailPanel({ threat }: { threat: BackendAlert }) {
  const iocs = threat.iocs || [];

  // Group IOCs from threat.iocs
  const grouped = iocs.reduce<Record<string, string[]>>((acc, ioc) => {
    const t = classifyIOC(ioc);
    (acc[t] = acc[t] || []).push(ioc);
    return acc;
  }, {});

  // Also include the matched indicator from backend (threat.indicator) if not already in iocs
  if (threat.indicator && !iocs.includes(threat.indicator)) {
    const t = classifyIOC(threat.indicator);
    grouped[t] = grouped[t] || [];
    if (!grouped[t].includes(threat.indicator)) grouped[t].unshift(threat.indicator);
  }

  const allIOCsFlat = Object.values(grouped).flat();
  const recs = getRecommendations(threat);

  return (
    <div className="grid grid-cols-1 md:grid-cols-2 border-t border-border bg-muted/20">

      {/* ── LEFT: Threat Intelligence Enrichment ── */}
      <div className="p-5 border-r border-border space-y-4">

        <div className="flex items-center gap-2 text-sm font-medium text-primary">
          <ExternalLink className="h-4 w-4" />
          Threat Intelligence Enrichment
        </div>

        {/* Match type + feed source */}
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-xs text-muted-foreground">Matched via:</span>
          <span className="inline-flex items-center px-2 py-0.5 rounded-full bg-primary/10 text-primary text-xs font-medium">
            {correlationLabel(threat.correlation_type || threat.detectionMethod || '')}
          </span>
          {threat.source && (
            <span className="inline-flex items-center px-2 py-0.5 rounded-full bg-muted border border-border text-muted-foreground text-xs">
              {threat.source}
            </span>
          )}
        </div>

        {/* IOCs grouped by type — each with live Enrich button */}
        {allIOCsFlat.length > 0 ? (
          <div className="space-y-3">
            <p className="text-xs font-medium text-muted-foreground uppercase tracking-wide">
              Indicators of Compromise ({allIOCsFlat.length} matched)
            </p>
            {Object.entries(grouped).map(([type, list]) => (
              <div key={type} className="space-y-1.5">
                <p className={`text-xs font-semibold ${IOC_LABEL[type]}`}>
                  {type}s — {list.length}
                </p>
                <div className="space-y-1.5">
                  {list.map(ioc => <EnrichmentCard key={ioc} ioc={ioc} />)}
                </div>
              </div>
            ))}
          </div>
        ) : (
          <p className="text-xs text-muted-foreground">No IOC indicators recorded for this alert.</p>
        )}

        {/* Affected accounts (brute force only) */}
        {(threat.affected_users?.length ?? 0) > 0 && (
          <div className="space-y-1.5">
            <p className="text-xs font-medium text-muted-foreground uppercase tracking-wide">Affected Accounts</p>
            <div className="flex flex-wrap gap-1.5">
              {threat.affected_users!.map(u => (
                <span key={u} className="inline-flex items-center gap-1 px-2 py-0.5 rounded border border-border bg-background text-xs font-mono">
                  <span className="h-2 w-2 rounded-full bg-orange-400 inline-block" />
                  {u}
                </span>
              ))}
            </div>
          </div>
        )}

        {/* Raw metadata from backend */}
        <div className="grid grid-cols-2 gap-x-4 gap-y-1 pt-2 text-xs border-t border-border">
          <span className="text-muted-foreground">Alert ID</span>
          <span className="font-mono text-[11px] break-all">{threat.id}</span>

          {threat.log_id && <>
            <span className="text-muted-foreground">Log ID</span>
            <span className="font-mono text-[11px]">{threat.log_id}</span>
          </>}

          <span className="text-muted-foreground">Timestamp</span>
          <span>{new Date(threat.timestamp).toLocaleString()}</span>

          <span className="text-muted-foreground">Risk score</span>
          <span className="font-semibold">{threat.threatScore?.toFixed(0) ?? threat.risk_score ?? '—'} / 100</span>

          <span className="text-muted-foreground">Status</span>
          <span className="capitalize">{threat.status || 'active'}</span>
        </div>
      </div>

      {/* ── RIGHT: Recommended Actions ── */}
      <div className="p-5 space-y-4">

        <div className="flex items-center gap-2 text-sm font-medium text-amber-600">
          <AlertTriangle className="h-4 w-4" />
          Recommended Actions
        </div>

        <ol className="space-y-2.5">
          {recs.map((r, i) => (
            <li key={i} className="flex items-start gap-3">
              <span className="flex h-5 w-5 shrink-0 items-center justify-center rounded-full bg-primary text-primary-foreground text-[10px] font-bold mt-0.5">
                {i + 1}
              </span>
              <span className="text-sm text-foreground leading-snug">{r}</span>
            </li>
          ))}
        </ol>

        {/* Detection method badge */}
        <div className="flex items-center gap-2 pt-3 border-t border-border">
          <span className="text-xs text-muted-foreground">Detection Method:</span>
          <span className="inline-flex items-center px-2.5 py-1 rounded bg-primary text-primary-foreground text-xs font-medium">
            {threat.detectionMethod || threat.source || 'Correlation Engine'}
          </span>
        </div>

        {/* Category tags */}
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-xs text-muted-foreground">Category:</span>
          {threat.category && (
            <Badge variant="outline" className="text-xs">{threat.category}</Badge>
          )}
          {threat.correlation_type && (
            <Badge variant="outline" className="text-xs capitalize">
              {threat.correlation_type.replace(/_/g, ' ')}
            </Badge>
          )}
        </div>

        {/* Severity + score */}
        <div className="flex items-center gap-3 pt-1 border-t border-border">
          <span className="text-xs text-muted-foreground">Severity:</span>
          <Badge variant="outline" className={`text-xs ${severityBadgeClass(threat.severity)}`}>
            {threat.severity}
          </Badge>
          <ScoreBar score={threat.threatScore ?? threat.risk_score ?? 0} />
        </div>
      </div>
    </div>
  );
}

// ── Main Table ────────────────────────────────────────────────────────────────

export function ThreatTable({ threats }: ThreatTableProps) {
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const toggle = (id: string) => setExpandedId(prev => (prev === id ? null : id));

  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-base flex items-center justify-between">
          <span>Threat Intelligence Table</span>
          {threats.length > 0 && (
            <span className="text-xs font-normal text-muted-foreground">
              {threats.length} threat{threats.length !== 1 ? 's' : ''} detected
            </span>
          )}
        </CardTitle>
      </CardHeader>
      <CardContent className="p-0">
        {threats.length === 0 ? (
          <p className="text-sm text-muted-foreground text-center py-12">
            No threats detected. Upload logs to begin analysis.
          </p>
        ) : (
          <div className="divide-y divide-border">

            {/* Column headers */}
            <div className="hidden md:grid grid-cols-[2fr_1fr_1fr_1fr_1fr_90px] gap-4 px-6 py-3 text-xs font-semibold uppercase tracking-wide text-muted-foreground bg-muted/40">
              <span>Threat</span>
              <span>Category</span>
              <span>Detection Method</span>
              <span>Score</span>
              <span>Timestamp</span>
              <span>Details</span>
            </div>

            {threats.map(threat => {
              const t = threat as BackendAlert;
              return (
                <div key={t.id}>
                  {/* Table row */}
                  <div
                    className="grid grid-cols-1 md:grid-cols-[2fr_1fr_1fr_1fr_1fr_90px] gap-4 px-6 py-4 items-center hover:bg-muted/20 transition-colors cursor-pointer"
                    onClick={() => toggle(t.id)}
                  >
                    {/* Title + subtitle */}
                    <div className="flex items-start gap-3 min-w-0">
                      <SeverityIcon s={t.severity} />
                      <div className="min-w-0">
                        <p className="text-sm font-medium truncate leading-tight">
                          {t.title || t.message}
                        </p>
                        <p className="text-xs text-muted-foreground truncate mt-0.5">
                          {t.message || t.description || t.title}
                        </p>
                      </div>
                    </div>

                    {/* Category */}
                    <Badge variant="outline" className="text-xs font-normal w-fit">
                      {t.category || (t.correlation_type?.replace(/_/g, ' ')) || '—'}
                    </Badge>

                    {/* Detection method / source */}
                    <span className="text-xs text-muted-foreground">
                      {t.detectionMethod || t.source || '—'}
                    </span>

                    {/* Score bar */}
                    <ScoreBar score={t.threatScore ?? t.risk_score ?? 0} />

                    {/* Timestamp */}
                    <span className="text-xs text-muted-foreground whitespace-nowrap">
                      {new Date(t.timestamp).toLocaleString()}
                    </span>

                    {/* Severity badge + expand toggle */}
                    <div className="flex items-center gap-1">
                      <Badge variant="outline" className={`text-xs ${severityBadgeClass(t.severity)}`}>
                        {t.severity}
                      </Badge>
                      <Button
                        variant="ghost"
                        size="icon"
                        className="h-6 w-6 shrink-0"
                        onClick={e => { e.stopPropagation(); toggle(t.id); }}
                      >
                        {expandedId === t.id
                          ? <ChevronUp className="h-4 w-4" />
                          : <ChevronDown className="h-4 w-4" />}
                      </Button>
                    </div>
                  </div>

                  {/* Expandable detail panel */}
                  {expandedId === t.id && <DetailPanel threat={t} />}
                </div>
              );
            })}
          </div>
        )}
      </CardContent>
    </Card>
  );
}