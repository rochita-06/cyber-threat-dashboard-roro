import { useEffect, useState } from 'react';
import { AlertTriangle, X } from 'lucide-react';
import type { ThreatEvent } from '@/utils/threatAnalyzer';

interface AlertPanelProps {
  threats: ThreatEvent[];
}

export function AlertPanel({ threats }: AlertPanelProps) {
  const [visible, setVisible] = useState<ThreatEvent[]>([]);

  useEffect(() => {
    const critical = threats.filter(t => t.severity === 'CRITICAL' || t.severity === 'HIGH');
    if (critical.length > 0) {
      setVisible(critical.slice(0, 3));
      const timer = setTimeout(() => setVisible([]), 8000);
      return () => clearTimeout(timer);
    }
  }, [threats]);

  if (visible.length === 0) return null;

  return (
    <div className="fixed top-4 right-4 z-50 space-y-2 max-w-sm">
      {visible.map(t => (
        <div key={t.id} className="bg-card border border-critical/30 rounded-lg p-4 shadow-lg animate-in slide-in-from-right">
          <div className="flex items-start justify-between gap-2">
            <div className="flex items-start gap-2">
              <AlertTriangle className="h-5 w-5 text-critical flex-shrink-0 mt-0.5" />
              <div>
                <p className="text-sm font-semibold">{t.severity} Alert</p>
                <p className="text-xs text-muted-foreground mt-1">{t.title}</p>
              </div>
            </div>
            <button onClick={() => setVisible(v => v.filter(x => x.id !== t.id))}>
              <X className="h-4 w-4 text-muted-foreground" />
            </button>
          </div>
        </div>
      ))}
    </div>
  );
}
