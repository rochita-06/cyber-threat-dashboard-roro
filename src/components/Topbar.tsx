import { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { Search, Bell, ShieldAlert, Menu, User } from 'lucide-react';
import { cn } from '@/lib/utils';

interface TopbarProps {
  onMenuClick?: () => void;
  /** Overall posture: drives the live threat-level chip. */
  threatLevel?: 'CRITICAL' | 'ELEVATED' | 'GUARDED' | 'LOW';
  alertCount?: number;
}

const LEVEL_STYLES: Record<NonNullable<TopbarProps['threatLevel']>, string> = {
  CRITICAL: 'bg-critical/10 text-critical border-critical/30',
  ELEVATED: 'bg-high/10 text-high border-high/30',
  GUARDED: 'bg-medium/10 text-medium-foreground border-medium/30',
  LOW: 'bg-emerald-500/10 text-emerald-600 border-emerald-500/30',
};

export function Topbar({ onMenuClick, threatLevel = 'GUARDED', alertCount = 0 }: TopbarProps) {
  const [query, setQuery] = useState('');
  const navigate = useNavigate();

  const runSearch = () => {
    const q = query.trim();
    if (!q) return;
    navigate(`/ioc-search?q=${encodeURIComponent(q)}`);
  };

  return (
    <header className="sticky top-0 z-30 flex h-16 items-center gap-3 border-b border-border bg-card/80 px-4 backdrop-blur supports-[backdrop-filter]:bg-card/60">
      {/* Mobile menu */}
      <button
        onClick={onMenuClick}
        className="rounded-lg border border-border p-2 text-muted-foreground hover:text-foreground md:hidden"
        aria-label="Open menu"
      >
        <Menu className="h-5 w-5" />
      </button>

      {/* Global IOC command search */}
      <div className="relative max-w-xl flex-1">
        <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" />
        <input
          value={query}
          onChange={e => setQuery(e.target.value)}
          onKeyDown={e => e.key === 'Enter' && runSearch()}
          placeholder="Search any IP, domain, or file hash…"
          className="h-10 w-full rounded-lg border border-border bg-background pl-10 pr-16 text-sm outline-none transition-colors focus:border-primary focus:ring-2 focus:ring-primary/20"
        />
        <kbd className="absolute right-3 top-1/2 hidden -translate-y-1/2 rounded border border-border bg-muted px-1.5 py-0.5 text-[10px] font-medium text-muted-foreground sm:inline-block">
          Enter ↵
        </kbd>
      </div>

      <div className="flex items-center gap-2 md:gap-3">
        {/* Live threat level */}
        <div
          className={cn(
            'hidden items-center gap-2 rounded-full border px-3 py-1.5 text-xs font-semibold sm:flex',
            LEVEL_STYLES[threatLevel]
          )}
        >
          <ShieldAlert className="h-3.5 w-3.5" />
          <span className="hidden md:inline">Threat level:</span> {threatLevel}
        </div>

        {/* Alerts */}
        <button
          className="relative rounded-lg border border-border bg-background p-2 text-muted-foreground transition-colors hover:text-foreground"
          aria-label="Alerts"
        >
          <Bell className="h-5 w-5" />
          {alertCount > 0 && (
            <span className="absolute -right-1 -top-1 flex h-4 min-w-4 items-center justify-center rounded-full bg-critical px-1 text-[10px] font-bold text-white">
              {alertCount > 9 ? '9+' : alertCount}
            </span>
          )}
        </button>

        {/* Profile */}
        <button
          className="flex h-9 w-9 items-center justify-center rounded-full bg-gradient-to-br from-primary to-blue-700 text-white"
          aria-label="Account"
        >
          <User className="h-4 w-4" />
        </button>
      </div>
    </header>
  );
}
