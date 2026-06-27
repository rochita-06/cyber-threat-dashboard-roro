import { useState } from 'react';
import { NavLink } from 'react-router-dom';
import {
  LayoutDashboard, Activity, Search, MapPin, GitBranch, Brain,
  FileText, Bot, ChevronsRight, ShieldCheck, Settings, LifeBuoy,
} from 'lucide-react';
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

interface SidebarProps {
  open: boolean;
  setOpen: (v: boolean) => void;
}

export function Sidebar({ open, setOpen }: SidebarProps) {
  return (
    <nav
      className={cn(
        'sticky top-0 z-40 hidden h-screen shrink-0 flex-col border-r border-border bg-card p-2 shadow-sm transition-all duration-300 ease-in-out md:flex',
        open ? 'w-64' : 'w-16'
      )}
    >
      {/* Brand */}
      <div className="mb-4 border-b border-border pb-3">
        <div className="flex items-center gap-3 rounded-md p-2">
          <div className="grid size-10 shrink-0 place-content-center rounded-lg bg-gradient-to-br from-primary to-blue-700 shadow-sm">
            <ShieldCheck className="h-5 w-5 text-white" />
          </div>
          {open && (
            <div className="min-w-0">
              <span className="block truncate text-sm font-semibold text-foreground">
                ThreatLens
              </span>
              <span className="block text-xs text-muted-foreground">CTI Platform</span>
            </div>
          )}
        </div>
      </div>

      {/* Main nav */}
      <div className="flex-1 space-y-1 overflow-y-auto overflow-x-hidden">
        {navItems.map(item => (
          <NavLink
            key={item.to}
            to={item.to}
            end={item.to === '/'}
            title={item.label}
            className={({ isActive }) =>
              cn(
                'relative flex h-11 w-full items-center rounded-md transition-all duration-200',
                isActive
                  ? 'border-l-2 border-primary bg-primary/10 font-medium text-primary shadow-sm'
                  : 'text-muted-foreground hover:bg-muted hover:text-foreground'
              )
            }
          >
            <div className="grid h-full w-12 place-content-center">
              <item.icon className="h-4.5 w-4.5" />
            </div>
            {open && <span className="truncate text-sm">{item.label}</span>}
          </NavLink>
        ))}

        {open && (
          <div className="border-t border-border pt-3">
            <p className="px-3 py-2 text-xs font-medium uppercase tracking-wide text-muted-foreground">
              System
            </p>
            <button className="flex h-11 w-full items-center rounded-md text-muted-foreground transition-colors hover:bg-muted hover:text-foreground">
              <div className="grid h-full w-12 place-content-center"><Settings className="h-4.5 w-4.5" /></div>
              <span className="text-sm">Settings</span>
            </button>
            <button className="flex h-11 w-full items-center rounded-md text-muted-foreground transition-colors hover:bg-muted hover:text-foreground">
              <div className="grid h-full w-12 place-content-center"><LifeBuoy className="h-4.5 w-4.5" /></div>
              <span className="text-sm">Help &amp; Support</span>
            </button>
          </div>
        )}
      </div>

      {/* Collapse toggle */}
      <button
        onClick={() => setOpen(!open)}
        className="mt-2 flex items-center border-t border-border pt-2 text-muted-foreground transition-colors hover:text-foreground"
      >
        <div className="grid h-10 w-12 place-content-center">
          <ChevronsRight
            className={cn('h-4 w-4 transition-transform duration-300', open && 'rotate-180')}
          />
        </div>
        {open && <span className="text-sm font-medium">Collapse</span>}
      </button>
    </nav>
  );
}
