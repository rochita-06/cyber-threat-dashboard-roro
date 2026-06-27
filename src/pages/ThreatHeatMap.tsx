import { useState, useEffect, useRef, useCallback } from 'react';
import { MapPin, AlertTriangle, Shield, TrendingUp, RefreshCw, Wifi, WifiOff } from 'lucide-react';
import L from 'leaflet';
import 'leaflet/dist/leaflet.css';
import { API_BASE } from '@/api/client';

// ─── Constants ────────────────────────────────────────────────────────────────

const POLL_INTERVAL_MS = 30_000;
const HOURS = Array.from({ length: 24 }, (_, i) => i);
const DAYS  = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'];

// ─── State centres (lat, lng) ─────────────────────────────────────────────────

const STATE_CENTRES = {
  MH: [19.7,  75.7],
  TN: [11.1,  78.7],
  TS: [18.1,  79.0],
  KA: [15.3,  75.7],
  DL: [28.7,  77.1],
  WB: [22.9,  87.8],
  GJ: [22.3,  71.2],
  RJ: [27.0,  74.2],
  UP: [26.8,  80.9],
  AP: [15.9,  79.7],
  MP: [22.9,  78.7],
  BR: [25.9,  85.1],
  OR: [20.9,  85.1],
  KL: [10.5,  76.2],
  PB: [31.1,  75.3],
  HR: [29.1,  76.1],
};

const STATE_CODE_TO_NAME = {
  MH: 'Maharashtra', TN: 'Tamil Nadu',      TS: 'Telangana',
  KA: 'Karnataka',   DL: 'Delhi',           WB: 'West Bengal',
  GJ: 'Gujarat',     RJ: 'Rajasthan',       UP: 'Uttar Pradesh',
  AP: 'Andhra Pradesh', MP: 'Madhya Pradesh', BR: 'Bihar',
  OR: 'Odisha',      KL: 'Kerala',          PB: 'Punjab', HR: 'Haryana',
};

// ─── Mock data ────────────────────────────────────────────────────────────────

const LOGS = [
  { user: 'admin', ip: '104.18.26.120',   status: 'SUCCESS', timestamp: '2026-03-25T05:02:54' },
  { user: 'emp1',  ip: '192.178.211.139', status: 'SUCCESS', timestamp: '2026-03-25T05:03:00' },
  { user: 'admin', ip: '192.178.211.113', status: 'FAILED',  timestamp: '2026-03-25T05:03:05' },
  { user: 'emp1',  ip: '20.207.73.82',    status: 'FAILED',  timestamp: '2026-03-25T05:03:10' },
  { user: 'emp1',  ip: '192.178.211.100', status: 'FAILED',  timestamp: '2026-03-25T05:03:15' },
  { user: 'emp2',  ip: '20.207.73.82',    status: 'SUCCESS', timestamp: '2026-03-25T05:03:20' },
  { user: 'emp2',  ip: '104.18.26.120',   status: 'FAILED',  timestamp: '2026-03-25T05:03:26' },
  { user: 'emp2',  ip: '104.18.26.120',   status: 'FAILED',  timestamp: '2026-03-25T05:03:31' },
  { user: 'admin', ip: '192.178.211.101', status: 'FAILED',  timestamp: '2026-03-25T05:03:36' },
  { user: 'emp2',  ip: '20.207.73.82',    status: 'SUCCESS', timestamp: '2026-03-25T05:03:41' },
  { user: 'admin', ip: '192.178.211.100', status: 'SUCCESS', timestamp: '2026-03-25T05:03:47' },
  { user: 'emp1',  ip: '104.18.26.120',   status: 'FAILED',  timestamp: '2026-03-25T05:03:52' },
  { user: 'admin', ip: '20.207.73.82',    status: 'SUCCESS', timestamp: '2026-03-25T05:03:57' },
  { user: 'admin', ip: '104.18.26.120',   status: 'SUCCESS', timestamp: '2026-03-25T05:04:02' },
  { user: 'admin', ip: '20.207.73.82',    status: 'FAILED',  timestamp: '2026-03-25T05:04:08' },
  { user: 'emp2',  ip: '104.18.26.120',   status: 'SUCCESS', timestamp: '2026-03-25T05:04:13' },
  { user: 'emp2',  ip: '192.178.211.139', status: 'SUCCESS', timestamp: '2026-03-25T05:04:18' },
  { user: 'emp2',  ip: '104.18.26.120',   status: 'FAILED',  timestamp: '2026-03-25T05:04:23' },
  { user: 'emp2',  ip: '20.207.73.82',    status: 'FAILED',  timestamp: '2026-03-25T05:04:28' },
  { user: 'emp2',  ip: '192.178.211.113', status: 'FAILED',  timestamp: '2026-03-25T05:04:34' },
  { user: 'admin', ip: '20.207.73.82',    status: 'FAILED',  timestamp: '2026-03-25T05:04:39' },
  { user: 'admin', ip: '104.18.27.120',   status: 'SUCCESS', timestamp: '2026-03-25T05:04:44' },
  { user: 'admin', ip: '104.18.27.120',   status: 'FAILED',  timestamp: '2026-03-25T05:04:49' },
  { user: 'emp2',  ip: '192.178.211.101', status: 'SUCCESS', timestamp: '2026-03-25T05:04:54' },
  { user: 'emp1',  ip: '20.207.73.82',    status: 'FAILED',  timestamp: '2026-03-25T05:04:59' },
  { user: 'emp1',  ip: '20.207.73.82',    status: 'SUCCESS', timestamp: '2026-03-25T05:05:05' },
  { user: 'emp2',  ip: '104.18.27.120',   status: 'FAILED',  timestamp: '2026-03-25T05:05:10' },
  { user: 'emp1',  ip: '20.207.73.82',    status: 'SUCCESS', timestamp: '2026-03-25T05:05:15' },
  { user: 'admin', ip: '192.178.211.139', status: 'FAILED',  timestamp: '2026-03-25T05:05:21' },
  { user: 'admin', ip: '20.207.73.82',    status: 'SUCCESS', timestamp: '2026-03-25T05:05:26' },
  { user: 'emp2',  ip: '104.18.27.120',   status: 'SUCCESS', timestamp: '2026-03-25T05:05:31' },
  { user: 'emp2',  ip: '192.178.211.100', status: 'SUCCESS', timestamp: '2026-03-25T05:05:36' },
  { user: 'admin', ip: '192.178.211.138', status: 'FAILED',  timestamp: '2026-03-25T05:05:41' },
  { user: 'emp2',  ip: '192.178.211.102', status: 'SUCCESS', timestamp: '2026-03-25T05:05:47' },
  { user: 'admin', ip: '192.178.211.113', status: 'FAILED',  timestamp: '2026-03-25T05:05:52' },
  { user: 'emp1',  ip: '104.18.27.120',   status: 'FAILED',  timestamp: '2026-03-25T05:05:57' },
  { user: 'emp1',  ip: '192.178.211.113', status: 'FAILED',  timestamp: '2026-03-25T05:06:02' },
  { user: 'emp1',  ip: '20.207.73.82',    status: 'FAILED',  timestamp: '2026-03-25T05:06:08' },
  { user: 'emp1',  ip: '192.178.211.113', status: 'SUCCESS', timestamp: '2026-03-25T05:06:13' },
  { user: 'emp1',  ip: '20.207.73.82',    status: 'SUCCESS', timestamp: '2026-03-25T05:08:58' },
  { user: 'emp1',  ip: '192.178.211.113', status: 'FAILED',  timestamp: '2026-03-25T05:09:04' },
  { user: 'emp1',  ip: '104.18.27.120',   status: 'FAILED',  timestamp: '2026-03-25T05:09:09' },
  { user: 'emp2',  ip: '104.18.26.120',   status: 'FAILED',  timestamp: '2026-03-25T05:09:14' },
  { user: 'emp1',  ip: '192.178.211.101', status: 'FAILED',  timestamp: '2026-03-25T05:09:19' },
  { user: 'emp2',  ip: '104.18.26.120',   status: 'FAILED',  timestamp: '2026-03-25T05:09:25' },
  { user: 'emp1',  ip: '20.207.73.82',    status: 'SUCCESS', timestamp: '2026-03-25T05:09:30' },
  { user: 'emp1',  ip: '104.18.26.120',   status: 'FAILED',  timestamp: '2026-03-25T05:09:35' },
];

const IP_TO_STATE = {
  '104.18.26.120':   'MH',
  '192.178.211.139': 'TN',
  '192.178.211.113': 'TS',
  '20.207.73.82':    'KA',
  '192.178.211.100': 'DL',
  '192.178.211.101': 'WB',
  '104.18.27.120':   'GJ',
  '192.178.211.138': 'RJ',
  '192.178.211.102': 'UP',
};

// ─── Data processing ──────────────────────────────────────────────────────────

function processLogsToStates(logs) {
  const map = {};
  logs.forEach(log => {
    const code = IP_TO_STATE[log.ip];
    if (!code) return;
    if (!map[code]) map[code] = { code, state: STATE_CODE_TO_NAME[code] || code, attacks: 0, failed: 0, success: 0 };
    map[code].attacks++;
    log.status === 'FAILED' ? map[code].failed++ : map[code].success++;
  });
  return Object.values(map);
}

function processLogsToHeatmap(logs) {
  const grid: Record<string, number> = {};
  logs.forEach(log => {
    const d      = new Date(log.timestamp);
    const dayIdx = (d.getDay() + 6) % 7;
    const hour   = d.getHours();
    const key    = `${dayIdx}-${hour}`;
    grid[key]    = (grid[key] || 0) + 1;
  });
  // FIX 1 & 2: cast values to number for Math.max and arithmetic
  const maxVal = Math.max(...Object.values(grid).map(Number), 1);
  return Object.entries(grid).map(([key, count]) => {
    const [day_idx, hour] = key.split('-').map(Number);
    return { day: DAYS[day_idx], day_idx, hour, value: Math.round((Number(count) / maxVal) * 100) };
  });
}

// ─── Helpers ──────────────────────────────────────────────────────────────────

function attackColor(attacks, max) {
  const r = attacks / max;
  if (r > 0.7) return '#ef4444';
  if (r > 0.4) return '#f97316';
  if (r > 0.2) return '#eab308';
  return '#3b82f6';
}

function threatLabel(attacks, max) {
  const r = attacks / max;
  if (r > 0.7) return 'CRITICAL';
  if (r > 0.4) return 'HIGH';
  if (r > 0.2) return 'MEDIUM';
  return 'LOW';
}

function cellColor(value) {
  if (value >= 80) return 'bg-red-500';
  if (value >= 60) return 'bg-orange-400';
  if (value >= 40) return 'bg-yellow-400';
  if (value >= 20) return 'bg-blue-400';
  return 'bg-blue-200';
}

function cellOpacity(value) {
  if (value >= 80) return 'opacity-100';
  if (value >= 60) return 'opacity-80';
  if (value >= 40) return 'opacity-60';
  if (value >= 20) return 'opacity-40';
  return 'opacity-20';
}

// ─── Component ────────────────────────────────────────────────────────────────

export default function ThreatHeatMap() {
  const [states,     setStates]     = useState([]);
  const [heatmap,    setHeatmap]    = useState([]);
  const [selected,   setSelected]   = useState(null);
  const [loading,    setLoading]    = useState(true);
  const [error,      setError]      = useState(null);
  const [isLive,     setIsLive]     = useState(true);
  const [lastUpdate, setLastUpdate] = useState(null);

  const mapContainerRef = useRef(null);
  const mapRef          = useRef(null);
  const markersRef      = useRef([]);
  const intervalRef     = useRef(null);

  const fetchAll = useCallback(async (isInitial = false) => {
    if (isInitial) setLoading(true);
    setError(null);
    try {
      // Backend-first: states derived from geolocating real threat source IPs.
      try {
        const res = await fetch(`${API_BASE}/heatmap`);
        if (res.ok) {
          const data = await res.json();
          if (data.states?.length) {
            setStates(data.states);
            setHeatmap(processLogsToHeatmap(LOGS));
            setLastUpdate(new Date());
            if (isInitial) setLoading(false);
            return;
          }
        }
      } catch {
        /* backend offline — fall back to local sample processing */
      }
      setStates(processLogsToStates(LOGS));
      setHeatmap(processLogsToHeatmap(LOGS));
      setLastUpdate(new Date());
    } catch (e) {
      setError('Failed to load threat data.');
      console.error(e);
    } finally {
      if (isInitial) setLoading(false);
    }
  }, []);

  useEffect(() => { fetchAll(true); }, [fetchAll]);

  useEffect(() => {
    if (!isLive) { if (intervalRef.current) clearInterval(intervalRef.current); return; }
    intervalRef.current = setInterval(() => fetchAll(false), POLL_INTERVAL_MS);
    return () => { if (intervalRef.current) clearInterval(intervalRef.current); };
  }, [isLive, fetchAll]);

  // ── Leaflet init ──────────────────────────────────────────────────────────────

  useEffect(() => {
    if (!mapContainerRef.current || mapRef.current) return;

    const map = L.map(mapContainerRef.current, {
      center: [22.5, 80],
      zoom: 4,
      minZoom: 3,
      maxZoom: 8,
      zoomControl: true,
      scrollWheelZoom: true,
    });

    L.tileLayer('https://{s}.basemaps.cartocdn.com/light_all/{z}/{x}/{y}{r}.png', {
      attribution: '&copy; <a href="https://carto.com/">CARTO</a> &copy; <a href="https://www.openstreetmap.org/copyright">OSM</a>',
      subdomains: 'abcd',
      maxZoom: 19,
    }).addTo(map);

    mapRef.current = map;
    return () => { map.remove(); mapRef.current = null; };
  }, []);

  // ── Bubble markers ────────────────────────────────────────────────────────────

  useEffect(() => {
    const map = mapRef.current;
    if (!map) return;

    markersRef.current.forEach(m => m.remove());
    markersRef.current = [];

    if (states.length === 0) return;

    const maxVal = Math.max(...states.map(s => s.attacks), 1);

    states.forEach(s => {
      const centre = STATE_CENTRES[s.code];
      if (!centre) return;

      const ratio  = s.attacks / maxVal;
      const color  = attackColor(s.attacks, maxVal);
      const radius = Math.max(14, Math.round(ratio * 44));

      const tipHtml = `
        <div style="font-family:system-ui;font-size:12px;min-width:140px;line-height:1.6;">
          <div style="font-weight:600;font-size:13px;margin-bottom:2px;">${s.state}</div>
          <div style="color:#64748b;">${s.attacks} attacks total</div>
          <div style="color:#64748b;">${s.failed} failed &nbsp;·&nbsp; ${s.success} success</div>
          <div style="margin-top:5px;display:inline-block;padding:2px 8px;border-radius:999px;background:${color};color:#fff;font-size:11px;font-weight:600;">
            ${threatLabel(s.attacks, maxVal)}
          </div>
        </div>`;

      const pulse = L.circleMarker(centre as [number, number], {
        radius:      radius + 7,
        color,
        fillColor:   color,
        fillOpacity: 0.12,
        weight:      1.5,
        opacity:     0.45,
        interactive: true,
      }).addTo(map);

      const dot = L.circleMarker(centre as [number, number], {
        radius,
        color:       '#ffffff',
        fillColor:   color,
        fillOpacity: 0.88,
        weight:      2.5,
        interactive: true,
      }).addTo(map);

      // FIX 3: cast offset to [number, number] tuple
      const tipOpts = { sticky: true, className: 'threat-tip', direction: 'top' as const, offset: [0, -4] as [number, number] };
      dot.bindTooltip(tipHtml, tipOpts);
      pulse.bindTooltip(tipHtml, tipOpts);

      const onClick = () => setSelected(prev => prev?.code === s.code ? null : s);
      dot.on('click', onClick);
      pulse.on('click', onClick);

      markersRef.current.push(pulse, dot);
    });
  }, [states]);

  // ── Derived values ────────────────────────────────────────────────────────────

  const totalAttacks  = states.reduce((s, o) => s + o.attacks, 0);
  const totalFailed   = states.reduce((s, o) => s + o.failed, 0);
  const stateMax      = Math.max(...states.map(s => s.attacks), 1);
  const stateTotalAtk = states.reduce((s, o) => s + o.attacks, 0);
  const criticalCount = states.filter(s => s.attacks / stateMax > 0.7).length;

  const hmMap = {};
  for (const cell of heatmap) {
    if (!hmMap[cell.day_idx]) hmMap[cell.day_idx] = {};
    hmMap[cell.day_idx][cell.hour] = cell.value;
  }

  // ── Render ────────────────────────────────────────────────────────────────────

  return (
    <div className="min-h-screen space-y-6 p-4 md:p-6">

      <style>{`
        .threat-tip {
          background: #ffffff !important;
          border: 1px solid #e2e8f0 !important;
          border-radius: 12px !important;
          padding: 10px 14px !important;
          box-shadow: 0 8px 24px rgba(0,0,0,0.10) !important;
          color: #1e293b !important;
        }
        .threat-tip::before { display: none !important; }
        .leaflet-container { background: #f8fafc !important; }
        .leaflet-control-attribution { font-size: 9px !important; }
      `}</style>

      {/* Header */}
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-foreground">India Threat Map</h1>
          <p className="text-sm text-muted-foreground">
            State-level login attack origins
            {lastUpdate && ` · updated ${lastUpdate.toLocaleTimeString()}`}
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            onClick={() => setIsLive(v => !v)}
            className={`flex items-center gap-1.5 rounded-lg border px-3 py-1.5 text-xs font-medium transition-colors ${
              isLive ? 'border-green-400 text-green-700 bg-green-50' : 'border-gray-200 text-gray-500 bg-white'
            }`}
          >
            {isLive ? <Wifi className="h-3.5 w-3.5" /> : <WifiOff className="h-3.5 w-3.5" />}
            {isLive ? 'Live' : 'Paused'}
          </button>
          <button
            onClick={() => fetchAll(false)}
            className="flex items-center gap-1.5 rounded-lg border border-gray-200 bg-white px-3 py-1.5 text-xs text-gray-500 hover:bg-gray-50"
          >
            <RefreshCw className="h-3.5 w-3.5" /> Refresh
          </button>
        </div>
      </div>

      {error && (
        <div className="rounded-lg border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-600">{error}</div>
      )}

      {/* Stat cards */}
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-4">
        {[
          { label: 'Total Attacks',   value: totalAttacks,  icon: <Shield className="h-5 w-5 text-blue-400" />,       color: 'text-foreground' },
          { label: 'Failed Logins',   value: totalFailed,   icon: <AlertTriangle className="h-5 w-5 text-red-400" />, color: 'text-red-500'  },
          { label: 'States Affected', value: states.length, icon: <MapPin className="h-5 w-5 text-orange-400" />,     color: 'text-foreground' },
          { label: 'Critical Zones',  value: criticalCount, icon: <TrendingUp className="h-5 w-5 text-red-400" />,    color: 'text-red-500'  },
        ].map(s => (
          <div key={s.label} className="surface-card flex items-center justify-between p-4">
            <div>
              <p className="mb-1 text-xs font-medium text-muted-foreground">{s.label}</p>
              <p className={`text-2xl font-bold ${s.color}`}>{loading ? '—' : s.value}</p>
            </div>
            {s.icon}
          </div>
        ))}
      </div>

      {/* Map card */}
      <div className="bg-white rounded-xl border border-gray-100 shadow-sm p-5">
        <div className="flex items-center justify-between mb-4">
          <div className="flex items-center gap-2">
            <MapPin className="h-5 w-5 text-blue-500" />
            <span className="font-semibold text-gray-800 text-base">India State Threat Map</span>
          </div>
          {isLive && (
            <span className="flex items-center gap-1.5 text-xs text-green-600">
              <span className="relative flex h-2 w-2">
                <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-green-400 opacity-75" />
                <span className="relative inline-flex rounded-full h-2 w-2 bg-green-500" />
              </span>
              Live · 30s
            </span>
          )}
        </div>

        <div className="flex flex-col lg:flex-row gap-5">

          {/* Leaflet map */}
          <div className="relative flex-1 rounded-xl overflow-hidden border border-gray-100" style={{ height: 500 }}>
            {loading && (
              <div className="absolute inset-0 z-[999] flex items-center justify-center bg-white text-sm text-gray-400 rounded-xl">
                Loading map…
              </div>
            )}
            <div ref={mapContainerRef} className="h-full w-full" />

            {/* Legend overlay */}
            <div className="absolute bottom-4 left-3 z-[1000] flex items-center gap-3 text-xs bg-white/90 backdrop-blur-sm rounded-xl px-3 py-2 border border-gray-100 shadow-sm pointer-events-none">
              {[
                { color: '#ef4444', label: 'Critical' },
                { color: '#f97316', label: 'High'     },
                { color: '#eab308', label: 'Medium'   },
                { color: '#3b82f6', label: 'Low'      },
              ].map(l => (
                <div key={l.label} className="flex items-center gap-1">
                  <span className="inline-block h-2.5 w-2.5 rounded-full" style={{ background: l.color }} />
                  <span className="text-gray-600">{l.label}</span>
                </div>
              ))}
              <span className="text-gray-400 ml-1">· bubble size = intensity</span>
            </div>
          </div>

          {/* Sidebar state list */}
          <div className="w-full lg:w-60 space-y-2">
            <p className="text-sm font-medium text-gray-700">Top Attack States</p>
            <div className="space-y-1 max-h-[460px] overflow-y-auto pr-1">
              {[...states]
                .sort((a, b) => b.attacks - a.attacks)
                .map((s, i) => (
                  <div
                    key={s.code}
                    onClick={() => setSelected(selected?.code === s.code ? null : s)}
                    className={`flex items-center gap-3 rounded-lg border px-3 py-2 cursor-pointer transition-colors ${
                      selected?.code === s.code
                        ? 'border-blue-300 bg-blue-50'
                        : 'border-gray-100 hover:bg-gray-50 bg-white'
                    }`}
                  >
                    <span className="text-xs text-gray-400 w-4 shrink-0">{i + 1}</span>
                    <span className="font-medium text-sm text-gray-800 flex-1 truncate">{s.state}</span>
                    <div className="w-12 h-1.5 rounded-full bg-gray-100 overflow-hidden shrink-0">
                      <div
                        className="h-full rounded-full transition-all duration-700"
                        style={{
                          width: `${(s.attacks / stateMax) * 100}%`,
                          background: attackColor(s.attacks, stateMax),
                        }}
                      />
                    </div>
                    <span className="text-xs font-bold text-gray-700 w-6 text-right shrink-0">
                      {s.attacks}
                    </span>
                  </div>
                ))}
            </div>
          </div>
        </div>

        {/* Selected state detail */}
        {selected && (
          <div className="mt-4 rounded-xl border border-gray-100 bg-slate-50 p-4 flex flex-wrap items-center gap-6">
            <div>
              <p className="text-xs text-gray-400">State</p>
              <p className="font-bold text-base text-gray-900">{selected.state} ({selected.code})</p>
            </div>
            <div>
              <p className="text-xs text-gray-400">Total Attacks</p>
              <p className="font-bold text-base text-red-500">{selected.attacks}</p>
            </div>
            <div>
              <p className="text-xs text-gray-400">Failed / Success</p>
              <p className="font-bold text-base text-gray-900">{selected.failed} / {selected.success}</p>
            </div>
            <div>
              <p className="text-xs text-gray-400">Share</p>
              <p className="font-bold text-base text-gray-900">
                {((selected.attacks / stateTotalAtk) * 100).toFixed(1)}%
              </p>
            </div>
            <div>
              <p className="text-xs text-gray-400 mb-1">Threat Level</p>
              <span
                className="inline-block text-xs font-semibold px-2.5 py-1 rounded-full text-white"
                style={{ background: attackColor(selected.attacks, stateMax) }}
              >
                {threatLabel(selected.attacks, stateMax)}
              </span>
            </div>
          </div>
        )}
      </div>

      {/* Activity heatmap */}
      <div className="bg-white rounded-xl border border-gray-100 shadow-sm p-5">
        <div className="flex items-center gap-2 mb-4">
          <TrendingUp className="h-5 w-5 text-blue-500" />
          <span className="font-semibold text-gray-800 text-base">Attack Activity Heatmap (Day × Hour)</span>
        </div>

        {loading ? (
          <div className="flex items-center justify-center h-32 text-sm text-gray-400">Loading heatmap…</div>
        ) : (
          <div className="overflow-x-auto">
            <div className="min-w-[640px]">
              <div className="flex ml-10 mb-1">
                {HOURS.map(h => (
                  <div key={h} className="flex-1 text-center text-[10px] text-gray-400">
                    {h % 4 === 0 ? `${h}h` : ''}
                  </div>
                ))}
              </div>
              {DAYS.map((day, di) => (
                <div key={day} className="flex items-center mb-0.5">
                  <div className="w-10 text-[11px] text-gray-400 text-right pr-2">{day}</div>
                  {HOURS.map(h => {
                    const val = hmMap[di]?.[h] ?? 0;
                    return (
                      <div
                        key={h}
                        className={`flex-1 aspect-square rounded-sm mx-px ${cellColor(val)} ${cellOpacity(val)}`}
                        title={`${day} ${h}:00 — Activity: ${val}`}
                      />
                    );
                  })}
                </div>
              ))}
              <div className="flex items-center gap-3 mt-3 text-xs text-gray-400">
                <span>Low</span>
                <div className="flex gap-0.5">
                  {['bg-blue-200', 'bg-blue-400', 'bg-yellow-400', 'bg-orange-400', 'bg-red-500'].map(c => (
                    <div key={c} className={`h-3 w-6 rounded-sm ${c}`} />
                  ))}
                </div>
                <span>High</span>
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}