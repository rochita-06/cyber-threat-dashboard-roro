import { Shield, AlertOctagon, AlertTriangle, Info } from 'lucide-react';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import {
  PieChart, Pie, Cell, BarChart, Bar, XAxis, YAxis, CartesianGrid, Tooltip,
  ResponsiveContainer, RadarChart, Radar,
  PolarGrid, PolarAngleAxis, PolarRadiusAxis,
} from 'recharts';
import type { ThreatEvent } from '@/utils/threatAnalyzer';

interface ThreatStatsProps {
  threats: ThreatEvent[];
  metricsTrend?: { day: string; critical: number; high: number; medium: number; low: number }[];
  /** When false, the 5 severity stat boxes are not rendered (handled elsewhere). */
  showStatBoxes?: boolean;
}

// Normalize severity to uppercase so "high", "HIGH", "High" all match
function sev(t: ThreatEvent) {
  return (t.severity || '').toUpperCase();
}

// Prefer threatScore, fall back to risk_score (backend field), then 0
function score(t: ThreatEvent): number {
  return (t as any).threatScore ?? (t as any).risk_score ?? 0;
}

export function ThreatStats({ threats, metricsTrend, showStatBoxes = true }: ThreatStatsProps) {
  const critical = threats.filter(t => sev(t) === 'CRITICAL').length;
  const high     = threats.filter(t => sev(t) === 'HIGH').length;
  const medium   = threats.filter(t => sev(t) === 'MEDIUM').length;
  const low      = threats.filter(t => sev(t) === 'LOW').length;

  // ── Timeline chart ──────────────────────────────────────────────────────────
  // Prefer backend metricsTrend when available; fall back to bucketing local threats
  let trendData: { day: string; critical: number; high: number; medium: number; low: number }[];

  if (metricsTrend && metricsTrend.length > 0) {
    trendData = metricsTrend;
  } else if (threats.length > 0) {
    const hourSet = new Set(threats.map(t => new Date(t.timestamp).getHours()));
    const useMinutes = hourSet.size <= 1;

    const bucketMap = new Map<string, { critical: number; high: number; medium: number; low: number }>();
    threats.forEach(t => {
      const d = new Date(t.timestamp);
      const label = useMinutes
        ? `${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}`
        : `${String(d.getHours()).padStart(2, '0')}:00`;
      if (!bucketMap.has(label)) bucketMap.set(label, { critical: 0, high: 0, medium: 0, low: 0 });
      const b = bucketMap.get(label)!;
      const s = sev(t);
      if (s === 'CRITICAL')     b.critical++;
      else if (s === 'HIGH')    b.high++;
      else if (s === 'MEDIUM')  b.medium++;
      else                      b.low++;
    });

    trendData = Array.from(bucketMap.entries())
      .sort((a, b) => a[0].localeCompare(b[0]))
      .map(([label, v]) => ({ day: label, ...v }));
  } else {
    trendData = [
      { day: '00:00', critical: 0, high: 0, medium: 0, low: 0 },
      { day: '06:00', critical: 0, high: 0, medium: 0, low: 0 },
      { day: '12:00', critical: 0, high: 0, medium: 0, low: 0 },
      { day: '18:00', critical: 0, high: 0, medium: 0, low: 0 },
      { day: '23:00', critical: 0, high: 0, medium: 0, low: 0 },
    ];
  }

  // ── Severity pie ────────────────────────────────────────────────────────────
  const severityData = [
    { name: 'Critical', value: critical, color: 'hsl(0, 84%, 60%)' },
    { name: 'High',     value: high,     color: 'hsl(25, 95%, 53%)' },
    { name: 'Medium',   value: medium,   color: 'hsl(45, 93%, 47%)' },
    { name: 'Low',      value: low,      color: 'hsl(210, 40%, 75%)' },
  ].filter(d => d.value > 0);

  // ── Category bar ────────────────────────────────────────────────────────────
  const categoryMap = new Map<string, number>();
  threats.forEach(t => {
    const cat = t.category || (t as any).correlation_type?.replace(/_/g, ' ') || 'Unknown';
    categoryMap.set(cat, (categoryMap.get(cat) || 0) + 1);
  });
  const categoryData = Array.from(categoryMap.entries())
    .map(([name, count]) => ({ name, count }))
    .sort((a, b) => b.count - a.count);

  // ── Detection methods bar ───────────────────────────────────────────────────
  const methodMap = new Map<string, number>();
  threats.forEach(t => {
    const method = t.detectionMethod || (t as any).source || 'Unknown';
    methodMap.set(method, (methodMap.get(method) || 0) + 1);
  });
  const methodData = Array.from(methodMap.entries()).map(([name, value]) => ({ name, value }));

  // ── IOC types ───────────────────────────────────────────────────────────────
  const allIOCs     = threats.flatMap(t => t.iocs || []);
  const ipCount     = allIOCs.filter(i => /^\d+\.\d+\.\d+\.\d+$/.test(i)).length;
  const hashCount   = allIOCs.filter(i => i.length > 20 && !/\./.test(i)).length;
  const domainCount = allIOCs.length - ipCount - hashCount;
  const iocData = [
    { name: 'IPs',     count: ipCount },
    { name: 'Domains', count: domainCount },
    { name: 'Hashes',  count: hashCount },
  ];

  // ── Radar ───────────────────────────────────────────────────────────────────
  const radarData = [
    { category: 'Brute Force',   value: threats.filter(t => /brute/i.test(t.category || '')).length * 20 },
    { category: 'C2',            value: threats.filter(t => /command/i.test(t.category || '')).length * 20 },
    { category: 'Malware',       value: threats.filter(t => /malware/i.test(t.category || '')).length * 20 },
    { category: 'Phishing',      value: threats.filter(t => /domain|phish/i.test(t.category || '')).length * 20 },
    { category: 'Suspicious IP', value: threats.filter(t => /\bip\b/i.test(t.category || '')).length * 20 },
    { category: 'Other',         value: threats.filter(t => !/brute|command|malware|domain|phish|\bip\b/i.test(t.category || '')).length * 20 },
  ];

  // ── Top threats: sort by score descending, take top 5 ───────────────────────
  const topThreats = [...threats]
    .sort((a, b) => score(b) - score(a))
    .slice(0, 5);

  const avgScore = threats.length > 0
    ? threats.reduce((s, t) => s + score(t), 0) / threats.length
    : 0;

  const stats = [
    { label: 'Total Threats', value: threats.length, icon: Shield,        color: 'text-primary' },
    { label: 'Critical',      value: critical,        icon: AlertOctagon,  color: 'text-critical' },
    { label: 'High',          value: high,            icon: AlertTriangle, color: 'text-high' },
    { label: 'Medium',        value: medium,          icon: Info,          color: 'text-medium-foreground' },
    { label: 'Low',           value: low,             icon: Shield,        color: 'text-muted-foreground' },
  ];

  const useMinutes = threats.length > 0 &&
    new Set(threats.map(t => new Date(t.timestamp).getHours())).size <= 1;

  return (
    <div className="space-y-4">

      {/* ── Stat boxes (optional — dashboard renders its own KPI row) ── */}
      {showStatBoxes && (
        <div className="grid grid-cols-2 lg:grid-cols-5 gap-3">
          {stats.map(s => (
            <Card key={s.label}>
              <CardContent className="p-4">
                <div className="flex items-center justify-between">
                  <div>
                    <p className="text-xs text-muted-foreground">{s.label}</p>
                    <p className={`text-2xl font-bold ${s.color}`}>{s.value}</p>
                    {threats.length === 0 && (
                      <p className="text-xs text-muted-foreground mt-1">Upload logs</p>
                    )}
                  </div>
                  <s.icon className={`h-6 w-6 ${s.color}`} />
                </div>
              </CardContent>
            </Card>
          ))}
        </div>
      )}

      {/* ── Today's threat timeline bar chart ── */}
      <Card>
        <CardHeader>
          <CardTitle className="text-base flex items-center justify-between">
            <span>
              Today's Detected Threats
              {threats.length > 0 && !metricsTrend && (
                <span className="text-xs font-normal text-muted-foreground ml-2">
                  {useMinutes ? '(by minute)' : '(by hour)'}
                </span>
              )}
            </span>
            {threats.length > 0 && (
              <Badge variant="outline" className="text-xs">
                Avg Score: {avgScore.toFixed(1)}/100
              </Badge>
            )}
          </CardTitle>
        </CardHeader>
        <CardContent>
          {threats.length === 0 ? (
            <p className="text-sm text-muted-foreground text-center py-16">
              Upload logs to see today's threat timeline
            </p>
          ) : (
            <ResponsiveContainer width="100%" height={240}>
              <BarChart data={trendData} barCategoryGap="30%">
                <CartesianGrid strokeDasharray="3 3" stroke="hsl(214,32%,91%)" vertical={false} />
                <XAxis dataKey="day" tick={{ fontSize: 12 }} />
                <YAxis allowDecimals={false} tick={{ fontSize: 12 }} />
                <Tooltip
                  content={({ active, payload, label }) => {
                    if (!active || !payload?.length) return null;
                    return (
                      <div className="rounded-lg border border-border bg-background p-3 shadow-md text-xs space-y-1">
                        <p className="font-semibold mb-1">{label}</p>
                        {payload.map(p => (
                          <div key={p.name} className="flex items-center gap-2">
                            <span className="h-2 w-2 rounded-full inline-block" style={{ background: p.fill }} />
                            <span className="capitalize text-muted-foreground">{p.name}:</span>
                            <span className="font-semibold">{p.value}</span>
                          </div>
                        ))}
                      </div>
                    );
                  }}
                />
                <Bar dataKey="critical" stackId="a" fill="hsl(0,84%,60%)"   name="Critical" />
                <Bar dataKey="high"     stackId="a" fill="hsl(25,95%,53%)"  name="High" />
                <Bar dataKey="medium"   stackId="a" fill="hsl(45,93%,47%)"  name="Medium" />
                <Bar dataKey="low"      stackId="a" fill="hsl(210,40%,75%)" name="Low"
                  radius={[4, 4, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          )}
        </CardContent>
      </Card>

      {threats.length > 0 && (
        <>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">

            {/* Severity pie */}
            <Card>
              <CardHeader><CardTitle className="text-base">Severity Distribution</CardTitle></CardHeader>
              <CardContent>
                <ResponsiveContainer width="100%" height={220}>
                  <PieChart>
                    <Pie
                      data={severityData}
                      dataKey="value"
                      cx="50%" cy="50%"
                      innerRadius={45} outerRadius={80}
                      paddingAngle={3}
                      label={({ name, percent }) => `${name}: ${(percent * 100).toFixed(0)}%`}
                    >
                      {severityData.map((d, i) => <Cell key={i} fill={d.color} />)}
                    </Pie>
                    <Tooltip />
                  </PieChart>
                </ResponsiveContainer>
              </CardContent>
            </Card>

            {/* Category bar */}
            <Card>
              <CardHeader><CardTitle className="text-base">Threats by Category</CardTitle></CardHeader>
              <CardContent>
                <ResponsiveContainer width="100%" height={220}>
                  <BarChart data={categoryData} layout="vertical">
                    <CartesianGrid strokeDasharray="3 3" stroke="hsl(214,32%,91%)" />
                    <XAxis type="number" allowDecimals={false} tick={{ fontSize: 12 }} />
                    <YAxis dataKey="name" type="category" tick={{ fontSize: 11 }} width={120} />
                    <Tooltip />
                    <Bar dataKey="count" fill="hsl(225,73%,50%)" radius={[0, 4, 4, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </CardContent>
            </Card>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">

            {/* IOC types */}
            <Card>
              <CardHeader><CardTitle className="text-base">IOC Types</CardTitle></CardHeader>
              <CardContent>
                <ResponsiveContainer width="100%" height={200}>
                  <BarChart data={iocData}>
                    <CartesianGrid strokeDasharray="3 3" stroke="hsl(214,32%,91%)" />
                    <XAxis dataKey="name" tick={{ fontSize: 12 }} />
                    <YAxis allowDecimals={false} />
                    <Tooltip />
                    <Bar dataKey="count" fill="hsl(270,60%,55%)" radius={[4, 4, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </CardContent>
            </Card>

            {/* Radar */}
            <Card>
              <CardHeader><CardTitle className="text-base">Threat Landscape</CardTitle></CardHeader>
              <CardContent>
                <ResponsiveContainer width="100%" height={200}>
                  <RadarChart data={radarData}>
                    <PolarGrid stroke="hsl(214,32%,91%)" />
                    <PolarAngleAxis dataKey="category" tick={{ fontSize: 10 }} />
                    <PolarRadiusAxis tick={false} axisLine={false} />
                    <Radar
                      dataKey="value"
                      stroke="hsl(225,73%,50%)"
                      fill="hsl(225,73%,50%)"
                      fillOpacity={0.25}
                      strokeWidth={2}
                    />
                  </RadarChart>
                </ResponsiveContainer>
              </CardContent>
            </Card>

            {/* Detection methods */}
            <Card>
              <CardHeader><CardTitle className="text-base">Detection Methods</CardTitle></CardHeader>
              <CardContent className="space-y-3 pt-2">
                {methodData.map(m => (
                  <div key={m.name} className="space-y-1">
                    <div className="flex items-center justify-between text-sm">
                      <span className="text-muted-foreground">{m.name}</span>
                      <span className="font-semibold">{m.value}</span>
                    </div>
                    <div className="h-2 w-full rounded-full bg-muted overflow-hidden">
                      <div
                        className="h-full rounded-full bg-primary"
                        style={{ width: `${(m.value / threats.length) * 100}%` }}
                      />
                    </div>
                  </div>
                ))}
              </CardContent>
            </Card>
          </div>

          {/* ── Top 5 threats by score ── */}
          <Card>
            <CardHeader><CardTitle className="text-base">Top Threats by Score</CardTitle></CardHeader>
            <CardContent>
              <div className="space-y-2">
                {topThreats.map((t, i) => {
                  const s = score(t);
                  const severity = sev(t);
                  return (
                    <div key={t.id} className="flex items-center gap-4 rounded-lg border border-border p-3">
                      <span className="flex h-7 w-7 items-center justify-center rounded-full bg-primary text-primary-foreground text-xs font-bold shrink-0">
                        {i + 1}
                      </span>
                      <div className="flex-1 min-w-0">
                        <p className="text-sm font-medium truncate">
                          {t.title || (t as any).message}
                        </p>
                        <p className="text-xs text-muted-foreground">
                          {t.category || (t as any).correlation_type?.replace(/_/g, ' ') || '—'}
                        </p>
                      </div>
                      <Badge
                        variant="outline"
                        className={`text-xs shrink-0 ${
                          severity === 'CRITICAL'
                            ? 'bg-red-100 text-red-700 border-red-300'
                            : severity === 'HIGH'
                            ? 'bg-orange-100 text-orange-700 border-orange-300'
                            : severity === 'MEDIUM'
                            ? 'bg-yellow-100 text-yellow-700 border-yellow-300'
                            : 'bg-blue-100 text-blue-700 border-blue-300'
                        }`}
                      >
                        {severity}
                      </Badge>
                      <div className="flex items-center gap-2 w-24 shrink-0">
                        <div className="h-2 flex-1 rounded-full bg-muted overflow-hidden">
                          <div
                            className={`h-full rounded-full ${
                              s >= 90 ? 'bg-red-500'
                              : s >= 75 ? 'bg-orange-400'
                              : s >= 50 ? 'bg-yellow-400'
                              : 'bg-blue-400'
                            }`}
                            style={{ width: `${s}%` }}
                          />
                        </div>
                        <span className="text-xs font-semibold w-8 text-right">{s.toFixed(0)}</span>
                      </div>
                    </div>
                  );
                })}
              </div>
            </CardContent>
          </Card>
        </>
      )}
    </div>
  );
}