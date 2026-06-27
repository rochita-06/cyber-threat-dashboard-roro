import { ShieldCheck, ShieldAlert, Radar } from 'lucide-react';
import { cn } from '@/lib/utils';
import type { ThreatEvent } from '@/utils/threatAnalyzer';

function sev(t: ThreatEvent) {
  return (t.severity || '').toUpperCase();
}

interface PostureHeroProps {
  threats: ThreatEvent[];
  logsProcessed?: number;
  avgResponseMs?: number;
}

/** Derive an overall posture from the current threat mix. */
function derivePosture(threats: ThreatEvent[]) {
  const critical = threats.filter(t => sev(t) === 'CRITICAL').length;
  const high = threats.filter(t => sev(t) === 'HIGH').length;

  if (critical > 0)
    return { level: 'CRITICAL', headline: 'Active critical threats detected', accent: 'from-rose-600 to-red-700', Icon: ShieldAlert };
  if (high > 0)
    return { level: 'ELEVATED', headline: 'Elevated threat activity', accent: 'from-amber-500 to-orange-600', Icon: ShieldAlert };
  if (threats.length > 0)
    return { level: 'GUARDED', headline: 'Threats under monitoring', accent: 'from-blue-600 to-indigo-700', Icon: Radar };
  return { level: 'STABLE', headline: 'No active threats — environment stable', accent: 'from-emerald-600 to-green-700', Icon: ShieldCheck };
}

export function PostureHero({ threats, logsProcessed = 0, avgResponseMs }: PostureHeroProps) {
  const { level, headline, accent, Icon } = derivePosture(threats);
  const critical = threats.filter(t => sev(t) === 'CRITICAL').length;
  const high = threats.filter(t => sev(t) === 'HIGH').length;

  return (
    <div className={cn('relative overflow-hidden rounded-2xl bg-gradient-to-br p-6 text-white shadow-md', accent)}>
      {/* decorative rings */}
      <span className="pointer-events-none absolute -right-10 -top-10 h-40 w-40 rounded-full bg-white/10" />
      <span className="pointer-events-none absolute -right-2 top-16 h-24 w-24 rounded-full bg-white/10" />

      <div className="relative flex flex-wrap items-center justify-between gap-6">
        <div className="flex items-center gap-4">
          <div className="grid h-14 w-14 shrink-0 place-content-center rounded-xl bg-white/15 backdrop-blur">
            <Icon className="h-7 w-7" />
          </div>
          <div>
            <p className="text-xs font-semibold uppercase tracking-widest text-white/70">
              Security Posture · {level}
            </p>
            <h2 className="mt-0.5 text-xl font-bold md:text-2xl">{headline}</h2>
            <p className="mt-1 text-sm text-white/80">
              {threats.length} threat{threats.length !== 1 ? 's' : ''} tracked
              {critical > 0 && ` · ${critical} critical`}
              {high > 0 && ` · ${high} high`}
            </p>
          </div>
        </div>

        <div className="flex gap-6">
          <div className="text-center">
            <p className="text-2xl font-bold">{logsProcessed.toLocaleString()}</p>
            <p className="text-xs text-white/70">Logs processed</p>
          </div>
          <div className="hidden h-12 w-px bg-white/20 sm:block" />
          <div className="text-center">
            <p className="text-2xl font-bold">{avgResponseMs != null ? `${avgResponseMs}ms` : '—'}</p>
            <p className="text-xs text-white/70">Avg response</p>
          </div>
        </div>
      </div>
    </div>
  );
}
