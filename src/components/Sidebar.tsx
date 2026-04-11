import { NavLink } from 'react-router-dom';
import { LayoutDashboard, Activity, Search, FileText, Shield, MapPin, GitBranch, Brain, Bot } from 'lucide-react';
import { cn } from '@/lib/utils';

const navItems = [
  { to: '/', label: 'Dashboard', icon: LayoutDashboard },
  { to: '/threat-feeds', label: 'Threat Feeds', icon: Activity },
  { to: '/ioc-search', label: 'IOC Search', icon: Search },
  { to: '/heat-map', label: 'India Heat Map', icon: MapPin },
  { to: '/attack-mapping', label: 'Attack Mapping', icon: GitBranch },
  { to: '/predictions', label: 'ML Predictions', icon: Brain },
  { to: '/reports', label: 'Reports', icon: FileText },
  { to: '/ai-assistant', label: 'AI Assistant', icon: Bot },
];

export function Sidebar() {
  return (
    <aside className="fixed inset-y-0 left-0 z-40 flex w-64 flex-col bg-[hsl(222,84%,5%)] text-[hsl(210,40%,98%)]">
      <div className="flex items-center gap-3 px-5 py-5">
        <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-primary">
          <Shield className="h-5 w-5 text-primary-foreground" />
        </div>
        <span className="text-lg font-bold tracking-tight">CTI Platform</span>
      </div>

      <nav className="mt-2 flex-1 space-y-0.5 px-3 overflow-y-auto">
        {navItems.map(item => (
          <NavLink
            key={item.to}
            to={item.to}
            end={item.to === '/'}
            className={({ isActive }) =>
              cn(
                'flex items-center gap-3 rounded-lg px-4 py-2.5 text-sm font-medium transition-colors',
                isActive
                  ? 'bg-primary text-primary-foreground shadow-lg shadow-primary/30'
                  : 'text-[hsl(215,20%,65%)] hover:bg-[hsl(217,33%,17%)] hover:text-[hsl(210,40%,98%)]'
              )
            }
          >
            <item.icon className="h-4.5 w-4.5" />
            {item.label}
          </NavLink>
        ))}
      </nav>

      <div className="border-t border-[hsl(217,33%,17%)] px-5 py-4">
        <p className="text-xs text-[hsl(215,20%,65%)]">v2.0 — CTI Platform</p>
      </div>
    </aside>
  );
}
