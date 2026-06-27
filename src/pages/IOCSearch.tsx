import { useEffect, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { Search, Shield, MapPin, Server, ShieldCheck, ShieldAlert, Fingerprint } from 'lucide-react';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { API_BASE } from '@/api/client';
import { queryAllAPIs } from '@/utils/mockApiService';

interface SourceResult {
  source: string;
  isMalicious: boolean;
  threatScore: number;
  categories: string[];
  country?: string;
  city?: string;
  asn?: string;
  isp?: string;
  org?: string;
  region?: string;
  timezone?: string;
  usageType?: string;
  abuseReports?: number;
  vtMalicious?: number;
  vtTotal?: number;
  whois?: Record<string, unknown>;
}

interface SearchResult {
  ioc: string;
  type: string;
  results: SourceResult[];
  overallMalicious: boolean;
  avgScore: number;
  /** True when results came from the offline mock service, not a live backend. */
  simulated?: boolean;
}

function detectType(val: string): string {
  if (/^\d+\.\d+\.\d+\.\d+$/.test(val)) return 'ip';
  if (val.length > 20 && !/\./.test(val)) return 'hash';
  return 'domain';
}

function scoreColor(score: number) {
  if (score >= 70) return 'text-red-500';
  if (score >= 50) return 'text-orange-500';
  return 'text-muted-foreground';
}

/**
 * Maps the backend /ioc/enrich/{ip} response to SourceResult[]
 * Backend shape:
 * { ip, confidence, severity, abuse_reports, country, city, region,
 *   isp, org, usage_type, timezone, lat, lng,
 *   vt_malicious, vt_total_engines, vt_confidence,
 *   whois: { registrar, org, asn, asn_description, ... } }
 */
function mapEnrichResponse(data: Record<string, unknown>): SourceResult[] {
  const results: SourceResult[] = [];

  // ── AbuseIPDB / IP reputation block ──────────────────────────────────────
  const abuseScore = Number(data.confidence ?? 0);
  const abuseReports = Number(data.abuse_reports ?? 0);
  const severity = String(data.severity ?? 'low').toLowerCase();
  const isMaliciousAbuse = abuseScore > 0 || abuseReports > 0 || severity === 'high' || severity === 'critical';

  results.push({
    source: 'AbuseIPDB / IP Reputation',
    isMalicious: isMaliciousAbuse,
    threatScore: abuseScore,
    categories: data.usage_type ? [String(data.usage_type)] : [],
    country: data.country ? String(data.country) : undefined,
    city: data.city ? String(data.city) : undefined,
    region: data.region ? String(data.region) : undefined,
    isp: data.isp ? String(data.isp) : undefined,
    org: data.org ? String(data.org) : undefined,
    timezone: data.timezone ? String(data.timezone) : undefined,
    usageType: data.usage_type ? String(data.usage_type) : undefined,
    abuseReports,
  });

  // ── VirusTotal block ──────────────────────────────────────────────────────
  const vtMalicious = Number(data.vt_malicious ?? 0);
  const vtTotal = Number(data.vt_total_engines ?? 0);
  const vtConfidence = Number(data.vt_confidence ?? 0);
  const vtScore = vtTotal > 0 ? Math.round((vtMalicious / vtTotal) * 100) : vtConfidence;

  results.push({
    source: 'VirusTotal',
    isMalicious: vtMalicious > 0,
    threatScore: vtScore,
    categories: vtMalicious > 0 ? ['Flagged by AV engines'] : [],
    vtMalicious,
    vtTotal,
  });

  // ── WHOIS block ───────────────────────────────────────────────────────────
  if (data.whois && typeof data.whois === 'object') {
    const w = data.whois as Record<string, unknown>;
    results.push({
      source: 'WHOIS',
      isMalicious: false,
      threatScore: 0,
      categories: Array.isArray(w.status) ? w.status.map(String) : [],
      asn: w.asn ? `AS${w.asn} ${w.asn_description ?? ''}`.trim() : undefined,
      org: w.org ? String(w.org) : undefined,
      country: w.country ? String(w.country) : undefined,
      whois: w,
    });
  }

  return results;
}

/**
 * Offline fallback: when the backend is unreachable, query the bundled mock
 * intel service so the analyst still sees per-source verdict cards. Mirrors the
 * shape the result cards consume (SourceResult[]).
 */
async function mockEnrich(ioc: string, type: string): Promise<SourceResult[]> {
  const apiType = type === 'hash' || type === 'domain' || type === 'ip' ? type : 'domain';
  const results = await queryAllAPIs(ioc, apiType);
  return results.map(r => ({
    source: r.source,
    isMalicious: r.isMalicious,
    threatScore: r.threatScore,
    categories: r.categories,
    country: r.country,
    city: r.city,
    asn: r.asn,
  }));
}

export default function IOCSearch() {
  const [searchParams] = useSearchParams();
  const [query, setQuery]           = useState('');
  const [searching, setSearching]   = useState(false);
  const [result, setResult]         = useState<SearchResult | null>(null);
  const [history, setHistory]       = useState<SearchResult[]>([]);
  const [error, setError]           = useState<string | null>(null);

  // Honour ?q= handoff from the global command bar in the topbar.
  useEffect(() => {
    const q = searchParams.get('q');
    if (q) {
      setQuery(q);
      handleSearch(q);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [searchParams]);

  const handleSearch = async (overrideQuery?: string) => {
    const q = (overrideQuery ?? query).trim();
    if (!q) return;
    setSearching(true);
    setError(null);
    setResult(null);

    const type = detectType(q);
    let sources: SourceResult[];
    let simulated = false;

    try {
      let data: Record<string, unknown> = {};
      if (type === 'ip') {
        const res = await fetch(`${API_BASE}/ioc/enrich/${encodeURIComponent(q)}`);
        if (res.ok) data = await res.json();
        else throw new Error(`Backend error: ${res.status}`);
      } else {
        const res = await fetch(`${API_BASE}/enrichment/analyze`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ ioc: q, type }),
        });
        if (res.ok) data = await res.json();
        else throw new Error(`Backend error: ${res.status}`);
      }
      // Prefer the backend's correctly-labelled per-source array; fall back to
      // deriving sources from the flat fields for older backend shapes.
      if (Array.isArray((data as any).sources) && (data as any).sources.length) {
        sources = (data as any).sources as SourceResult[];
      } else {
        sources = mapEnrichResponse(data);
      }
    } catch (err) {
      // Backend unreachable — fall back to the bundled mock intel service so
      // the analyst still gets per-source verdicts (clearly flagged as simulated).
      console.warn('Live backend unavailable, using simulated intel:', err);
      sources = await mockEnrich(q, type);
      simulated = true;
    }

    const malCount = sources.filter(r => r.isMalicious).length;
    const scoringResults = sources.filter(r => r.threatScore > 0);
    const avgScore = scoringResults.length
      ? scoringResults.reduce((s, r) => s + r.threatScore, 0) / scoringResults.length
      : 0;

    const sr: SearchResult = {
      ioc: q,
      type,
      results: sources,
      overallMalicious: malCount >= 1,
      avgScore,
      simulated,
    };

    setResult(sr);
    setHistory(h => [sr, ...h.filter(x => x.ioc !== sr.ioc)].slice(0, 10));
    setSearching(false);
  };

  return (
    <div className="space-y-6 p-4 md:p-6">
      <div>
        <h1 className="text-2xl font-bold tracking-tight text-foreground">IOC Search</h1>
        <p className="text-sm text-muted-foreground">
          Look up any IP address, domain, or file hash across all threat intelligence sources
        </p>
      </div>

      {/* Search hero */}
      <div className="relative overflow-hidden rounded-2xl bg-gradient-to-br from-slate-800 to-slate-900 p-6 shadow-md md:p-8">
        <span className="pointer-events-none absolute -right-10 -top-10 h-40 w-40 rounded-full bg-white/5" />
        <div className="relative mx-auto max-w-2xl text-center">
          <div className="mx-auto mb-3 flex h-12 w-12 items-center justify-center rounded-xl bg-white/10">
            <Fingerprint className="h-6 w-6 text-white" />
          </div>
          <h2 className="text-lg font-semibold text-white">Indicator lookup</h2>
          <p className="mb-4 text-sm text-white/60">
            Enter an indicator of compromise to query every connected intel source at once
          </p>
          <div className="flex gap-2">
            <div className="relative flex-1">
              <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" />
              <Input
                value={query}
                onChange={e => setQuery(e.target.value)}
                onKeyDown={e => e.key === 'Enter' && handleSearch()}
                placeholder="e.g. 45.67.23.10, malicious-botnet.com, a1b2c3…"
                className="h-11 bg-white pl-10 font-mono text-sm text-slate-900"
              />
            </div>
            <Button
              onClick={() => handleSearch()}
              disabled={searching || !query.trim()}
              className="h-11 px-6"
            >
              {searching ? 'Searching…' : 'Search'}
            </Button>
          </div>
          <div className="mt-3 flex flex-wrap items-center justify-center gap-2">
            <span className="text-xs text-white/50">Try:</span>
            {['45.67.23.10', 'malicious-botnet.com', 'abc123xyz456malwarehash'].map(ex => (
              <button
                key={ex}
                onClick={() => { setQuery(ex); handleSearch(ex); }}
                className="rounded-full border border-white/20 px-3 py-1 font-mono text-xs text-white/80 transition-colors hover:bg-white/10"
              >
                {ex}
              </button>
            ))}
          </div>
        </div>
      </div>

      {/* Error */}
      {error && (
        <div className="rounded-lg border border-red-300 bg-red-50 px-4 py-3 text-sm text-red-600">
          {error}
        </div>
      )}

      {/* Loading */}
      {searching && (
        <Card>
          <CardContent className="p-8 text-center text-sm text-muted-foreground">
            Querying threat intelligence sources...
          </CardContent>
        </Card>
      )}

      {/* Result */}
      {result && !searching && (
        <Card className="overflow-hidden">
          {/* Verdict banner */}
          <div
            className={`flex items-center justify-between gap-4 p-5 ${
              result.overallMalicious
                ? 'bg-gradient-to-r from-rose-600 to-red-700'
                : 'bg-gradient-to-r from-emerald-600 to-green-700'
            } text-white`}
          >
            <div className="flex items-center gap-3">
              <div className="grid h-11 w-11 place-content-center rounded-xl bg-white/15">
                {result.overallMalicious ? <ShieldAlert className="h-6 w-6" /> : <ShieldCheck className="h-6 w-6" />}
              </div>
              <div>
                <p className="text-xs font-semibold uppercase tracking-widest text-white/70">Verdict</p>
                <p className="text-lg font-bold">
                  {result.overallMalicious ? 'Malicious indicator' : 'No threats found'}
                </p>
              </div>
            </div>
            <div className="text-right">
              <p className="font-mono text-sm font-medium text-white/90">{result.ioc}</p>
              <p className="text-xs text-white/60">{result.results.length} sources queried</p>
              {result.simulated && (
                <span className="mt-1 inline-block rounded-full bg-white/15 px-2 py-0.5 text-[10px] font-medium uppercase tracking-wide text-white/80">
                  Simulated intel
                </span>
              )}
            </div>
          </div>
          <CardContent className="space-y-4 pt-5">
            {/* Summary */}
            <div className="flex flex-wrap items-center gap-6 rounded-lg border border-border bg-muted/30 p-4">
              <div>
                <p className="text-xs text-muted-foreground">Indicator</p>
                <p className="font-mono font-semibold">{result.ioc}</p>
              </div>
              <div>
                <p className="text-xs text-muted-foreground">Type</p>
                <Badge variant="secondary">{result.type.toUpperCase()}</Badge>
              </div>
              <div>
                <p className="text-xs text-muted-foreground">Avg Score</p>
                <p className={`text-lg font-bold ${scoreColor(result.avgScore)}`}>
                  {result.avgScore.toFixed(1)}/100
                </p>
              </div>
              <div>
                <p className="text-xs text-muted-foreground">Sources</p>
                <p className="font-semibold">{result.results.length}</p>
              </div>
            </div>

            {/* Per-source cards */}
            <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
              {result.results.map((r, i) => (
                <div
                  key={i}
                  className={`rounded-lg border p-4 space-y-2 ${
                    r.isMalicious ? 'border-red-300 bg-red-50' : 'border-border'
                  }`}
                >
                  <div className="flex items-center justify-between">
                    <span className="font-medium text-sm">{r.source}</span>
                    <Badge
                      variant="outline"
                      className={r.isMalicious ? 'text-red-500 border-red-300' : 'text-muted-foreground'}
                    >
                      {r.isMalicious ? 'Malicious' : 'Clean'}
                    </Badge>
                  </div>

                  <p className="text-xs text-muted-foreground">
                    Score: <span className="font-semibold text-foreground">{r.threatScore}</span>/100
                  </p>

                  {/* VirusTotal engine count */}
                  {r.vtTotal !== undefined && (
                    <p className="text-xs text-muted-foreground">
                      VT Engines: <span className="font-semibold text-foreground">
                        {r.vtMalicious}/{r.vtTotal}
                      </span> flagged
                    </p>
                  )}

                  {/* Abuse reports */}
                  {r.abuseReports !== undefined && r.abuseReports > 0 && (
                    <p className="text-xs text-muted-foreground">
                      Abuse Reports: <span className="font-semibold text-foreground">{r.abuseReports}</span>
                    </p>
                  )}

                  {r.categories.length > 0 && (
                    <div className="flex flex-wrap gap-1">
                      {r.categories.map(c => (
                        <Badge key={c} variant="secondary" className="text-xs">{c}</Badge>
                      ))}
                    </div>
                  )}

                  {(r.country || r.city) && (
                    <p className="text-xs text-muted-foreground flex items-center gap-1">
                      <MapPin className="h-3 w-3" />
                      {[r.country, r.region, r.city].filter(Boolean).join(' · ')}
                    </p>
                  )}

                  {r.isp && (
                    <p className="text-xs text-muted-foreground flex items-center gap-1">
                      <Server className="h-3 w-3" /> {r.isp}
                    </p>
                  )}

                  {r.asn && (
                    <p className="text-xs text-muted-foreground flex items-center gap-1">
                      <Server className="h-3 w-3" /> {r.asn}
                    </p>
                  )}

                  {r.timezone && (
                    <p className="text-xs text-muted-foreground">🕐 {r.timezone}</p>
                  )}
                </div>
              ))}
            </div>
          </CardContent>
        </Card>
      )}

      {/* Search History */}
      {history.length > 0 && (
        <Card>
          <CardHeader>
            <CardTitle className="text-base">Search History</CardTitle>
          </CardHeader>
          <CardContent>
            <div className="space-y-2">
              {history.map((h, i) => (
                <button
                  key={i}
                  onClick={() => { setQuery(h.ioc); setResult(h); }}
                  className="flex w-full items-center justify-between rounded border border-border px-4 py-2.5 text-left hover:bg-muted/50 transition-colors"
                >
                  <div className="flex items-center gap-3">
                    <Badge variant="outline" className="text-xs">{h.type.toUpperCase()}</Badge>
                    <span className="font-mono text-sm">{h.ioc}</span>
                  </div>
                  <Badge
                    variant="outline"
                    className={h.overallMalicious
                      ? 'bg-red-50 text-red-500 border-red-300'
                      : 'bg-muted text-muted-foreground'}
                  >
                    {h.overallMalicious ? 'Malicious' : 'Clean'}
                  </Badge>
                </button>
              ))}
            </div>
          </CardContent>
        </Card>
      )}
    </div>
  );
}