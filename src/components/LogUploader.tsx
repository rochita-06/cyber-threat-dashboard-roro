import { useState } from 'react';
import { Upload } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Textarea } from '@/components/ui/textarea';
import { getSampleLogs, type LogRecord } from '@/utils/threatAnalyzer';

interface LogUploaderProps {
  onAnalyze: (logs: LogRecord[]) => void;
  isAnalyzing: boolean;
}

export function LogUploader({ onAnalyze, isAnalyzing }: LogUploaderProps) {
  const [logText, setLogText] = useState('');

  const handleAnalyze = () => {
    try {
      const logs = JSON.parse(logText) as LogRecord[];
      if (Array.isArray(logs)) onAnalyze(logs);  // passes raw logs to Dashboard
    } catch {
      alert('Invalid JSON. Please paste a valid JSON array of log records.');
    }
  };

  const loadSample = () => {
    const sample = getSampleLogs();
    setLogText(JSON.stringify(sample, null, 2));
  };

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <Upload className="h-5 w-5 text-primary" />
          Log Input
        </CardTitle>
      </CardHeader>
      <CardContent className="space-y-3">
        <p className="text-sm text-muted-foreground">Paste Log Records (JSON Array)</p>
        <Textarea
          value={logText}
          onChange={(e) => setLogText(e.target.value)}
          placeholder='[{"type":"login","user":"admin","ip":"45.67.23.10","status":"FAILED","timestamp":"2026-03-24T10:00:01"}]'
          className="min-h-[240px] font-mono text-xs"
        />
        <Button onClick={handleAnalyze} disabled={!logText.trim() || isAnalyzing} className="w-full">
          {isAnalyzing ? 'Analyzing...' : 'Analyze Logs'}
        </Button>
        <Button onClick={loadSample} variant="outline" className="w-full">
          Load Sample Logs
        </Button>
      </CardContent>
    </Card>
  );
}