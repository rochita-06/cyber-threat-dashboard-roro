import { useState } from 'react';
import { FileText, Download, Calendar, Shield, TrendingUp, Clock } from 'lucide-react';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';

interface Report {
  id: string;
  title: string;
  type: 'daily' | 'weekly' | 'incident';
  date: string;
  threatCount: number;
  criticalCount: number;
  status: 'ready' | 'generating';
}

const sampleReports: Report[] = [
  { id: '1', title: 'Daily Threat Summary — Mar 24, 2026', type: 'daily', date: '2026-03-24', threatCount: 12, criticalCount: 3, status: 'ready' },
  { id: '2', title: 'Daily Threat Summary — Mar 23, 2026', type: 'daily', date: '2026-03-23', threatCount: 8, criticalCount: 1, status: 'ready' },
  { id: '3', title: 'Weekly Report — Week 12', type: 'weekly', date: '2026-03-22', threatCount: 47, criticalCount: 9, status: 'ready' },
  { id: '4', title: 'Incident Report: Brute Force Campaign', type: 'incident', date: '2026-03-21', threatCount: 5, criticalCount: 2, status: 'ready' },
  { id: '5', title: 'Weekly Report — Week 11', type: 'weekly', date: '2026-03-15', threatCount: 32, criticalCount: 4, status: 'ready' },
];

export default function Reports() {
  const [reports] = useState(sampleReports);
  const [generating, setGenerating] = useState(false);

  const generateReport = () => {
    setGenerating(true);
    setTimeout(() => setGenerating(false), 2000);
  };

  const typeColor: Record<string, string> = {
    daily: 'bg-primary/10 text-primary border-primary/30',
    weekly: 'bg-intelligence/10 text-intelligence border-intelligence/30',
    incident: 'bg-critical/10 text-critical border-critical/30',
  };

  const typeIconBg: Record<string, string> = {
    daily: 'bg-blue-500/10 text-blue-600',
    weekly: 'bg-violet-500/10 text-violet-600',
    incident: 'bg-rose-500/10 text-rose-600',
  };

  return (
    <div className="space-y-6 p-4 md:p-6">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-foreground">Reports</h1>
          <p className="text-sm text-muted-foreground">Generate and view threat intelligence reports</p>
        </div>
        <Button onClick={generateReport} disabled={generating} className="gap-1.5">
          {generating ? 'Generating…' : (<><FileText className="h-4 w-4" /> Generate Report</>)}
        </Button>
      </div>

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
        <div className="surface-card flex items-center justify-between p-5">
          <div>
            <p className="text-xs font-medium text-muted-foreground">Total Reports</p>
            <p className="mt-1 text-3xl font-bold text-foreground">{reports.length}</p>
          </div>
          <div className="grid h-12 w-12 place-content-center rounded-xl bg-primary/10"><FileText className="h-6 w-6 text-primary" /></div>
        </div>
        <div className="surface-card flex items-center justify-between p-5">
          <div>
            <p className="text-xs font-medium text-muted-foreground">Threats This Week</p>
            <p className="mt-1 text-3xl font-bold text-amber-500">47</p>
          </div>
          <div className="grid h-12 w-12 place-content-center rounded-xl bg-amber-500/10"><TrendingUp className="h-6 w-6 text-amber-500" /></div>
        </div>
        <div className="surface-card flex items-center justify-between p-5">
          <div>
            <p className="text-xs font-medium text-muted-foreground">Last Generated</p>
            <p className="mt-1 text-3xl font-bold text-foreground">2h ago</p>
          </div>
          <div className="grid h-12 w-12 place-content-center rounded-xl bg-muted"><Clock className="h-6 w-6 text-muted-foreground" /></div>
        </div>
      </div>

      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <Shield className="h-5 w-5 text-primary" /> Report Archive
          </CardTitle>
        </CardHeader>
        <CardContent className="space-y-3">
          {reports.map(report => (
            <div key={report.id} className="flex items-center justify-between rounded-lg border border-border p-4 transition-colors hover:bg-muted/30">
              <div className="flex items-center gap-4">
                <div className={`grid h-10 w-10 shrink-0 place-content-center rounded-lg ${typeIconBg[report.type]}`}>
                  <FileText className="h-5 w-5" />
                </div>
                <div>
                  <p className="text-sm font-semibold">{report.title}</p>
                  <div className="mt-1 flex flex-wrap items-center gap-2">
                    <Badge variant="outline" className={`text-xs ${typeColor[report.type]}`}>{report.type}</Badge>
                    <span className="flex items-center gap-1 text-xs text-muted-foreground">
                      <Calendar className="h-3 w-3" /> {report.date}
                    </span>
                    <span className="text-xs text-muted-foreground">{report.threatCount} threats</span>
                    {report.criticalCount > 0 && (
                      <span className="rounded-full bg-rose-50 px-2 py-0.5 text-xs font-medium text-rose-600">
                        {report.criticalCount} critical
                      </span>
                    )}
                  </div>
                </div>
              </div>
              <Button size="sm" variant="outline" className="gap-1.5">
                <Download className="h-3.5 w-3.5" /> Export
              </Button>
            </div>
          ))}
        </CardContent>
      </Card>
    </div>
  );
}
