import { KpiCard } from '@/components/ui/kpi-card';
import { ShieldCheck, AlertOctagon, AlertTriangle, Info, ShieldQuestion } from 'lucide-react';
import type { ThreatEvent } from '@/utils/threatAnalyzer';

function sev(t: ThreatEvent) {
  return (t.severity || '').toUpperCase();
}

export function SeverityKpis({ threats }: { threats: ThreatEvent[] }) {
  const total = threats.length;
  const critical = threats.filter(t => sev(t) === 'CRITICAL').length;
  const high = threats.filter(t => sev(t) === 'HIGH').length;
  const medium = threats.filter(t => sev(t) === 'MEDIUM').length;
  const low = threats.filter(t => sev(t) === 'LOW').length;

  const cards = [
    { label: 'Total Threats', value: total, tone: 'primary' as const, icon: <ShieldQuestion className="h-4 w-4 text-blue-600 dark:text-blue-300" />, caption: 'Detected this session' },
    { label: 'Critical', value: critical, tone: 'danger' as const, icon: <AlertOctagon className="h-4 w-4 text-rose-600 dark:text-rose-300" />, caption: 'Immediate action' },
    { label: 'High', value: high, tone: 'warning' as const, icon: <AlertTriangle className="h-4 w-4 text-amber-600 dark:text-amber-300" />, caption: 'Investigate soon' },
    { label: 'Medium', value: medium, tone: 'default' as const, icon: <Info className="h-4 w-4 text-zinc-600 dark:text-zinc-300" />, caption: 'Monitor' },
    { label: 'Low', value: low, tone: 'success' as const, icon: <ShieldCheck className="h-4 w-4 text-emerald-600 dark:text-emerald-300" />, caption: 'Informational' },
  ];

  return (
    <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-5">
      {cards.map(c => (
        <KpiCard
          key={c.label}
          label={c.label}
          value={c.value}
          tone={c.tone}
          icon={c.icon}
          caption={c.caption}
        />
      ))}
    </div>
  );
}
