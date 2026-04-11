import { useState } from 'react';
import { Search, Shield, MapPin, Server } from 'lucide-react';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { API_BASE } from '@/api/client';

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

export default function IOCSearch() {
  const [query, setQuery]           = useState('');
  const [searching, setSearching]   = useState(false);
  const [result, setResult]         = useState<SearchResult | null>(null);
  const [history, setHistory]       = useState<SearchResult[]>([]);
  const [error, setError]           = useState<string | null>(null);

  const handleSearch = async (overrideQuery?: string) => {
    const q = (overrideQuery ?? query).trim();
    if (!q) return;
    setSearching(true);
    setError(null);
    setResult(null);

    try {
      const type = detectType(q);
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

      const sources = mapEnrichResponse(data);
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
      };

      setResult(sr);
      setHistory(h => [sr, ...h.filter(x => x.ioc !== sr.ioc)].slice(0, 10));
    } catch (err) {
      setError('Failed to reach backend. Please check your server.');
      console.error(err);
    } finally {
      setSearching(false);
    }
  };

  return (
    <div className="p-6 space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-foreground">IOC Search</h1>
        <p className="text-sm text-muted-foreground">
          Search any IP address, domain, or file hash across all threat intelligence sources
        </p>
      </div>

      {/* Search Box */}
      <Card>
        <CardContent className="p-6">
          <div className="flex gap-3">
            <div className="relative flex-1">
              <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-muted-foreground" />
              <Input
                value={query}
                onChange={e => setQuery(e.target.value)}
                onKeyDown={e => e.key === 'Enter' && handleSearch()}
                placeholder="Enter IP, domain, or file hash (e.g., 45.67.23.10)"
                className="pl-10"
              />
            </div>
            <Button onClick={() => handleSearch()} disabled={searching || !query.trim()}>
              {searching ? 'Searching...' : 'Search'}
            </Button>
          </div>
          <div className="flex gap-2 mt-3">
            {['45.67.23.10', 'malicious-botnet.com', 'abc123xyz456malwarehash'].map(ex => (
              <button
                key={ex}
                onClick={() => { setQuery(ex); handleSearch(ex); }}
                className="text-xs text-primary hover:underline"
              >
                {ex}
              </button>
            ))}
          </div>
        </CardContent>
      </Card>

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
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center justify-between text-base">
              <span className="flex items-center gap-2">
                <Shield className="h-5 w-5 text-primary" /> Analysis Result
              </span>
              <Badge className={result.overallMalicious ? 'bg-red-500 text-white' : 'bg-green-500 text-white'}>
                {result.overallMalicious ? '⚠ MALICIOUS' : '✓ CLEAN'}
              </Badge>
            </CardTitle>
          </CardHeader>
          <CardContent className="space-y-4">
            {/* Summary */}
            <div className="flex items-center gap-6 rounded-lg border border-border p-4">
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