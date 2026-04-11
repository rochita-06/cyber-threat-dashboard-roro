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

  return (
    <div className="p-6 space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-foreground">Reports</h1>
          <p className="text-sm text-muted-foreground">Generate and view threat intelligence reports</p>
        </div>
        <Button onClick={generateReport} disabled={generating}>
          {generating ? 'Generating...' : 'Generate Report'}
        </Button>
      </div>

      <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
        <Card>
          <CardContent className="p-4 flex items-center justify-between">
            <div>
              <p className="text-xs text-muted-foreground">Total Reports</p>
              <p className="text-2xl font-bold text-foreground">{reports.length}</p>
            </div>
            <FileText className="h-6 w-6 text-primary" />
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-4 flex items-center justify-between">
            <div>
              <p className="text-xs text-muted-foreground">Threats This Week</p>
              <p className="text-2xl font-bold text-high">47</p>
            </div>
            <TrendingUp className="h-6 w-6 text-high" />
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-4 flex items-center justify-between">
            <div>
              <p className="text-xs text-muted-foreground">Last Generated</p>
              <p className="text-2xl font-bold text-foreground">2h ago</p>
            </div>
            <Clock className="h-6 w-6 text-muted-foreground" />
          </CardContent>
        </Card>
      </div>

      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <Shield className="h-5 w-5 text-primary" /> Report Archive
          </CardTitle>
        </CardHeader>
        <CardContent className="space-y-3">
          {reports.map(report => (
            <div key={report.id} className="flex items-center justify-between rounded-lg border border-border p-4 hover:bg-muted/30 transition-colors">
              <div className="flex items-center gap-4">
                <FileText className="h-5 w-5 text-muted-foreground" />
                <div>
                  <p className="font-medium text-sm">{report.title}</p>
                  <div className="flex items-center gap-2 mt-1">
                    <Badge variant="outline" className={`text-xs ${typeColor[report.type]}`}>{report.type}</Badge>
                    <span className="text-xs text-muted-foreground flex items-center gap-1">
                      <Calendar className="h-3 w-3" /> {report.date}
                    </span>
                    <span className="text-xs text-muted-foreground">{report.threatCount} threats</span>
                    {report.criticalCount > 0 && (
                      <span className="text-xs text-critical">{report.criticalCount} critical</span>
                    )}
                  </div>
                </div>
              </div>
              <Button size="sm" variant="outline">
                <Download className="h-3.5 w-3.5 mr-1" /> Export
              </Button>
            </div>
          ))}
        </CardContent>
      </Card>
    </div>
  );
}
