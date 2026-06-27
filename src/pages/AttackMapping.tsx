import { useState, useEffect } from 'react';
import { GitBranch, Link2, Shield, Eye, RefreshCw, Settings, X } from 'lucide-react';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';

// ─── MOCK FALLBACK DATA ───────────────────────────────────────────────────────
const MOCK_DATA = [
  {
    id: '1',
    name: 'APT-X Brute Force Campaign',
    severity: 'CRITICAL',
    description: 'Coordinated brute force attack from Eastern European IPs targeting admin accounts, followed by lateral movement and data exfiltration.',
    nodes: [
      { id: 'a1', label: '45.67.23.10', type: 'ip' },
      { id: 'a2', label: '78.12.33.90', type: 'ip' },
      { id: 'a3', label: 'Admin Portal', type: 'target' },
      { id: 'a4', label: 'Brute Force', type: 'technique' },
      { id: 'a5', label: 'Lateral Movement', type: 'technique' },
      { id: 'a6', label: 'Data Exfiltration', type: 'technique' },
    ],
    edges: [
      { from: 'a1', to: 'a4', label: 'initiates' },
      { from: 'a2', to: 'a4', label: 'initiates' },
      { from: 'a4', to: 'a3', label: 'targets' },
      { from: 'a3', to: 'a5', label: 'leads to' },
      { from: 'a5', to: 'a6', label: 'enables' },
    ],
    mitreTechniques: ['T1110 - Brute Force', 'T1021 - Remote Services', 'T1048 - Exfiltration'],
  },
  {
    id: '2',
    name: 'Phishing → Malware Delivery Chain',
    severity: 'HIGH',
    description: 'Phishing emails with malicious attachments distributing trojan via compromised domains.',
    nodes: [
      { id: 'b1', label: 'evil-phishing.net', type: 'domain' },
      { id: 'b2', label: 'malicious-botnet.com', type: 'domain' },
      { id: 'b3', label: 'invoice.exe', type: 'hash' },
      { id: 'b4', label: 'Phishing Email', type: 'technique' },
      { id: 'b5', label: 'Trojan Drop', type: 'technique' },
      { id: 'b6', label: 'User Workstations', type: 'target' },
    ],
    edges: [
      { from: 'b1', to: 'b4', label: 'hosts' },
      { from: 'b4', to: 'b6', label: 'targets' },
      { from: 'b2', to: 'b3', label: 'delivers' },
      { from: 'b3', to: 'b5', label: 'executes' },
      { from: 'b5', to: 'b6', label: 'compromises' },
    ],
    mitreTechniques: ['T1566 - Phishing', 'T1204 - User Execution', 'T1059 - Scripting'],
  },
  {
    id: '3',
    name: 'C2 Communication via Encrypted Channel',
    severity: 'HIGH',
    description: 'Compromised server communicating with known C2 infrastructure over encrypted channels.',
    nodes: [
      { id: 'c1', label: 'server1 (10.0.0.10)', type: 'target' },
      { id: 'c2', label: '78.12.33.90', type: 'ip' },
      { id: 'c3', label: 'Encrypted C2', type: 'technique' },
      { id: 'c4', label: 'Beacon Activity', type: 'technique' },
    ],
    edges: [
      { from: 'c1', to: 'c3', label: 'connects to' },
      { from: 'c3', to: 'c2', label: 'communicates' },
      { from: 'c2', to: 'c4', label: 'sends' },
      { from: 'c4', to: 'c1', label: 'controls' },
    ],
    mitreTechniques: ['T1071 - Application Layer Protocol', 'T1573 - Encrypted Channel'],
  },
];

const nodeColors = {
  ip:        'bg-red-500/10 text-red-400 border-red-500/30',
  domain:    'bg-orange-500/10 text-orange-400 border-orange-500/30',
  hash:      'bg-violet-500/10 text-violet-400 border-violet-500/30',
  actor:     'bg-red-500/10 text-red-400 border-red-500/30',
  technique: 'bg-blue-500/10 text-blue-400 border-blue-500/30',
  target:    'bg-yellow-500/10 text-yellow-300 border-yellow-500/30',
};

// ─── API CONFIG MODAL ─────────────────────────────────────────────────────────
function ApiConfigModal({ onClose, onSave, initialUrl, initialAuth, initialPath }) {
  const [url, setUrl]   = useState(initialUrl);
  const [auth, setAuth] = useState(initialAuth);
  const [path, setPath] = useState(initialPath);

  return (
    <div className="fixed inset-0 bg-black/60 backdrop-blur-sm z-50 flex items-center justify-center p-4">
      <div className="bg-background border border-border rounded-xl w-full max-w-md p-6 shadow-2xl">
        <div className="flex items-center justify-between mb-4">
          <h2 className="font-bold text-lg">API Configuration</h2>
          <button onClick={onClose} className="text-muted-foreground hover:text-foreground"><X className="w-4 h-4" /></button>
        </div>

        <p className="text-xs text-muted-foreground mb-4">
          Leave URL blank to use built-in mock data for development.
        </p>

        <div className="space-y-3">
          <div>
            <label className="text-xs font-semibold text-muted-foreground uppercase tracking-wide">Base API URL</label>
            <input
              value={url} onChange={e => setUrl(e.target.value)}
              placeholder="https://your-api.com/api/v1"
              className="mt-1 w-full rounded-lg border border-border bg-muted/30 px-3 py-2 text-sm outline-none focus:border-primary font-mono"
            />
          </div>
          <div>
            <label className="text-xs font-semibold text-muted-foreground uppercase tracking-wide">Authorization Header (optional)</label>
            <input
              value={auth} onChange={e => setAuth(e.target.value)}
              placeholder="Bearer <token>"
              className="mt-1 w-full rounded-lg border border-border bg-muted/30 px-3 py-2 text-sm outline-none focus:border-primary font-mono"
            />
          </div>
          <div>
            <label className="text-xs font-semibold text-muted-foreground uppercase tracking-wide">Endpoint Path</label>
            <input
              value={path} onChange={e => setPath(e.target.value)}
              placeholder="/attack-chains"
              className="mt-1 w-full rounded-lg border border-border bg-muted/30 px-3 py-2 text-sm outline-none focus:border-primary font-mono"
            />
          </div>
        </div>

        <div className="mt-4 p-3 rounded-lg bg-muted/30 border border-border">
          <p className="text-xs font-semibold text-muted-foreground mb-1">Expected response shape</p>
          <pre className="text-[10px] text-muted-foreground overflow-auto">{`{ "chains": [ { "id", "name", "severity",
  "description", "nodes": [{"id","label","type"}],
  "edges": [{"from","to","label"}],
  "mitreTechniques": ["T1110 - Brute Force"] } ] }`}</pre>
        </div>

        <div className="flex justify-end gap-2 mt-5">
          <button onClick={onClose} className="px-4 py-2 rounded-lg border border-border text-sm hover:bg-muted/30">Cancel</button>
          <button onClick={() => onSave(url, auth, path)} className="px-4 py-2 rounded-lg bg-primary text-primary-foreground text-sm font-semibold">Save & Fetch</button>
        </div>
      </div>
    </div>
  );
}

// ─── MAIN COMPONENT ───────────────────────────────────────────────────────────
export default function AttackMapping() {
  const [chains, setChains]         = useState([]);
  const [selected, setSelected]     = useState(null);
  const [loading, setLoading]       = useState(true);
  const [error, setError]           = useState('');
  const [showConfig, setShowConfig] = useState(false);
  const [usingMock, setUsingMock]   = useState(false);

  // Persist config in localStorage
  const [apiUrl,  setApiUrl]  = useState(() => localStorage.getItem('cti_url')  || '');
  const [apiAuth, setApiAuth] = useState(() => localStorage.getItem('cti_auth') || '');
  const [apiPath, setApiPath] = useState(() => localStorage.getItem('cti_path') || '/attack-chains');

  const fetchData = async (url = apiUrl, auth = apiAuth, path = apiPath) => {
    setLoading(true);
    setError('');
    try {
      if (url) {
        const headers = { 'Content-Type': 'application/json' };
        if (auth) headers['Authorization'] = auth;
        const res  = await fetch(url + path, { headers });
        if (!res.ok) throw new Error(`HTTP ${res.status} ${res.statusText}`);
        const data = await res.json();
        const list = data.chains ?? data; // support both { chains: [] } and []
        setChains(list);
        setSelected(list[0] ?? null);
        setUsingMock(false);
      } else {
        // mock delay
        await new Promise(r => setTimeout(r, 400));
        setChains(MOCK_DATA);
        setSelected(MOCK_DATA[0]);
        setUsingMock(true);
      }
    } catch (e) {
      setError(e.message);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => { fetchData(); }, []);

  const handleSaveConfig = (url, auth, path) => {
    localStorage.setItem('cti_url',  url);
    localStorage.setItem('cti_auth', auth);
    localStorage.setItem('cti_path', path);
    setApiUrl(url); setApiAuth(auth); setApiPath(path);
    setShowConfig(false);
    fetchData(url, auth, path);
  };

  const totalCorrelations = chains.reduce((s, c) => s + (c.edges?.length ?? 0), 0);
  const totalMitre        = new Set(chains.flatMap(c => c.mitreTechniques ?? [])).size;

  return (
    <div className="space-y-6 p-4 md:p-6">
      {showConfig && (
        <ApiConfigModal
          onClose={() => setShowConfig(false)}
          onSave={handleSaveConfig}
          initialUrl={apiUrl} initialAuth={apiAuth} initialPath={apiPath}
        />
      )}

      {/* Header */}
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-foreground">Attack Relationship Mapping</h1>
          <p className="text-sm text-muted-foreground">Visualize correlations and attack chains across detected threats</p>
          {usingMock && <p className="text-xs text-yellow-400 mt-1">⚠ Using mock data — configure API endpoint for live data</p>}
          {error     && <p className="text-xs text-red-400 mt-1">⚠ {error}</p>}
        </div>
        <div className="flex gap-2">
          <button
            onClick={() => setShowConfig(true)}
            className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-border text-xs font-semibold hover:bg-muted/30"
          >
            <Settings className="w-3.5 h-3.5" /> API Settings
          </button>
          <button
            onClick={() => fetchData()}
            disabled={loading}
            className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-primary text-primary-foreground text-xs font-semibold disabled:opacity-50"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} /> Refresh
          </button>
        </div>
      </div>

      {/* Stats */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
        <div className="surface-card flex items-center justify-between p-5">
          <div>
            <p className="text-xs font-medium text-muted-foreground">Active Chains</p>
            <p className="mt-1 text-3xl font-bold text-foreground">{loading ? '…' : chains.length}</p>
          </div>
          <div className="grid h-12 w-12 place-content-center rounded-xl bg-primary/10"><GitBranch className="h-6 w-6 text-primary" /></div>
        </div>
        <div className="surface-card flex items-center justify-between p-5">
          <div>
            <p className="text-xs font-medium text-muted-foreground">Total Correlations</p>
            <p className="mt-1 text-3xl font-bold text-foreground">{loading ? '…' : totalCorrelations}</p>
          </div>
          <div className="grid h-12 w-12 place-content-center rounded-xl bg-violet-500/10"><Link2 className="h-6 w-6 text-violet-500" /></div>
        </div>
        <div className="surface-card flex items-center justify-between p-5">
          <div>
            <p className="text-xs font-medium text-muted-foreground">MITRE Techniques</p>
            <p className="mt-1 text-3xl font-bold text-foreground">{loading ? '…' : totalMitre}</p>
          </div>
          <div className="grid h-12 w-12 place-content-center rounded-xl bg-orange-500/10"><Shield className="h-6 w-6 text-orange-500" /></div>
        </div>
      </div>

      {/* Loading / Error state */}
      {loading && (
        <div className="flex items-center justify-center py-16 text-muted-foreground text-sm gap-2">
          <RefreshCw className="w-4 h-4 animate-spin" /> Fetching attack chain data…
        </div>
      )}

      {!loading && error && !chains.length && (
        <div className="text-center py-16 text-red-400 text-sm">Failed to load data. Check API settings and try again.</div>
      )}

      {/* Main content */}
      {!loading && chains.length > 0 && selected && (
        <div className="grid grid-cols-1 lg:grid-cols-[300px_1fr] gap-6">

          {/* Chain list */}
          <Card>
            <CardHeader><CardTitle className="text-base">Attack Chains</CardTitle></CardHeader>
            <CardContent className="space-y-2">
              {chains.map(chain => (
                <button
                  key={chain.id}
                  onClick={() => setSelected(chain)}
                  className={`w-full text-left rounded-lg border p-3 transition-all ${
                    selected.id === chain.id ? 'ring-2 ring-primary bg-muted/50' : 'border-border hover:bg-muted/30'
                  }`}
                >
                  <div className="flex items-center justify-between mb-1 gap-2">
                    <span className="text-sm font-medium leading-snug">{chain.name}</span>
                    <Badge variant="outline" className={`text-[10px] shrink-0 ${
                      chain.severity === 'CRITICAL' ? 'bg-red-500/10 text-red-400 border-red-500/30' : 'bg-orange-500/10 text-orange-400 border-orange-500/30'
                    }`}>{chain.severity}</Badge>
                  </div>
                  <p className="text-xs text-muted-foreground">{chain.nodes?.length ?? 0} nodes · {chain.edges?.length ?? 0} links</p>
                </button>
              ))}
            </CardContent>
          </Card>

          {/* Detail */}
          <Card>
            <CardHeader>
              <CardTitle className="text-base flex items-center justify-between">
                <span className="flex items-center gap-2">
                  <Eye className="h-5 w-5 text-primary" /> {selected.name}
                </span>
                <Badge variant="outline" className={
                  selected.severity === 'CRITICAL' ? 'bg-red-500/10 text-red-400 border-red-500/30' : 'bg-orange-500/10 text-orange-400 border-orange-500/30'
                }>{selected.severity}</Badge>
              </CardTitle>
            </CardHeader>
            <CardContent className="space-y-5">
              <p className="text-sm text-muted-foreground">{selected.description}</p>

              {/* Nodes */}
              <div>
                <p className="text-xs font-semibold text-muted-foreground mb-2 uppercase tracking-wide">Attack Nodes</p>
                <div className="flex flex-wrap gap-2">
                  {selected.nodes?.map(node => (
                    <div key={node.id} className={`rounded-lg border px-3 py-2 ${nodeColors[node.type] ?? nodeColors.target}`}>
                      <p className="text-[10px] uppercase font-bold opacity-70">{node.type}</p>
                      <p className="text-sm font-medium">{node.label}</p>
                    </div>
                  ))}
                </div>
              </div>

              {/* Flow */}
              <div>
                <p className="text-xs font-semibold text-muted-foreground mb-2 uppercase tracking-wide">Attack Flow</p>
                <div className="space-y-2">
                  {selected.edges?.map((edge, i) => {
                    const fromNode = selected.nodes?.find(n => n.id === edge.from);
                    const toNode   = selected.nodes?.find(n => n.id === edge.to);
                    return (
                      <div key={i} className="flex items-center gap-2 rounded border border-border p-2 flex-wrap">
                        <Badge variant="outline" className={`text-xs ${nodeColors[fromNode?.type] ?? ''}`}>{fromNode?.label}</Badge>
                        <span className="text-xs text-primary font-medium">→ {edge.label} →</span>
                        <Badge variant="outline" className={`text-xs ${nodeColors[toNode?.type] ?? ''}`}>{toNode?.label}</Badge>
                      </div>
                    );
                  })}
                </div>
              </div>

              {/* MITRE */}
              <div>
                <p className="text-xs font-semibold text-muted-foreground mb-2 uppercase tracking-wide">MITRE ATT&CK Techniques</p>
                <div className="flex flex-wrap gap-2">
                  {selected.mitreTechniques?.map(t => (
                    <Badge key={t} variant="secondary" className="text-xs">{t}</Badge>
                  ))}
                </div>
              </div>
            </CardContent>
          </Card>

        </div>
      )}
    </div>
  );
}