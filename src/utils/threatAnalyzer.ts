import { queryAllAPIs, type ApiResult } from './mockApiService';

export interface LogRecord {
  type: string;
  user?: string;
  ip?: string;
  status?: string;
  timestamp?: string;
  domain?: string;
  url?: string;
  file_hash?: string;
  file_name?: string;
  destination_ip?: string;
  port?: number;
  protocol?: string;
  bytes?: number;
}

export interface IOC {
  value: string;
  type: 'ip' | 'domain' | 'hash';
  relatedLogs: LogRecord[];
}

export interface ThreatEvent {
  id: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
  title: string;
  description: string;
  category: string;
  detectionMethod: string;
  threatScore: number;
  timestamp: string;
  iocs: string[];
  apiResults: ApiResult[];
  affectedAssets: string[];
  recommendedActions: string[];
  relatedLogs: LogRecord[];
}

function extractIOCs(logs: LogRecord[]): IOC[] {
  const iocMap = new Map<string, IOC>();

  for (const log of logs) {
    const addIOC = (value: string, type: IOC['type']) => {
      if (!value) return;
      const key = `${type}:${value}`;
      if (!iocMap.has(key)) {
        iocMap.set(key, { value, type, relatedLogs: [] });
      }
      iocMap.get(key)!.relatedLogs.push(log);
    };

    if (log.ip) addIOC(log.ip, 'ip');
    if (log.destination_ip) addIOC(log.destination_ip, 'ip');
    if (log.domain) addIOC(log.domain, 'domain');
    if (log.url) {
      try {
        const domain = new URL(log.url.startsWith('http') ? log.url : `http://${log.url}`).hostname;
        addIOC(domain, 'domain');
      } catch { /* skip */ }
    }
    if (log.file_hash) addIOC(log.file_hash, 'hash');
  }

  return Array.from(iocMap.values());
}

function getSeverity(score: number): ThreatEvent['severity'] {
  if (score >= 85) return 'CRITICAL';
  if (score >= 70) return 'HIGH';
  if (score >= 50) return 'MEDIUM';
  return 'LOW';
}

function getContext(ioc: IOC, apiResults: ApiResult[]): { category: string; title: string; actions: string[] } {
  const failedLogins = ioc.relatedLogs.filter(l => l.type === 'login' && l.status === 'FAILED').length;
  const hasNetworkTraffic = ioc.relatedLogs.some(l => l.type === 'network');

  if (ioc.type === 'ip') {
    if (failedLogins >= 3) {
      return {
        category: 'Brute Force Attack',
        title: `Malicious IP ${ioc.value} - Brute Force Detected`,
        actions: ['Block IP at firewall immediately', 'Reset affected user credentials', 'Enable account lockout policies', 'Review all access from this IP'],
      };
    }
    if (hasNetworkTraffic) {
      return {
        category: 'Command & Control',
        title: `Malicious IP ${ioc.value} - C2 Communication`,
        actions: ['Isolate affected systems', 'Block IP at network perimeter', 'Scan for persistence mechanisms', 'Conduct forensic analysis'],
      };
    }
    return {
      category: 'Suspicious IP',
      title: `Malicious IP Activity: ${ioc.value}`,
      actions: ['Monitor IP traffic closely', 'Block if confirmed malicious', 'Review related user accounts'],
    };
  }

  if (ioc.type === 'domain') {
    return {
      category: 'Malicious Domain',
      title: `Known Malicious Domain Accessed: ${ioc.value}`,
      actions: ['Block domain organization-wide', 'Contact affected users immediately', 'Check for credential theft', 'Scan systems for malware'],
    };
  }

  const fileName = ioc.relatedLogs.find(l => l.file_name)?.file_name || 'unknown';
  return {
    category: 'Malware Detection',
    title: `Malicious File Detected: ${fileName}`,
    actions: ['Quarantine affected file immediately', 'Scan all endpoints for this hash', 'Block hash in EDR solution', 'Investigate file origin'],
  };
}

function patternAnalysis(logs: LogRecord[]): ThreatEvent[] {
  const threats: ThreatEvent[] = [];
  const loginAttempts = new Map<string, LogRecord[]>();

  for (const log of logs) {
    if (log.type === 'login' && log.status === 'FAILED' && log.ip) {
      if (!loginAttempts.has(log.ip)) loginAttempts.set(log.ip, []);
      loginAttempts.get(log.ip)!.push(log);
    }
  }

  for (const [ip, attempts] of loginAttempts) {
    if (attempts.length >= 3) {
      threats.push({
        id: `pattern-bf-${ip}`,
        severity: 'MEDIUM',
        title: `Potential Brute Force from ${ip}`,
        description: `${attempts.length} failed login attempts detected from ${ip}`,
        category: 'Brute Force Attack',
        detectionMethod: 'Pattern Analysis',
        threatScore: 45 + attempts.length * 5,
        timestamp: attempts[attempts.length - 1].timestamp || new Date().toISOString(),
        iocs: [ip],
        apiResults: [],
        affectedAssets: [...new Set(attempts.map(a => a.user).filter(Boolean))] as string[],
        recommendedActions: ['Monitor IP activity', 'Enforce rate limiting', 'Enable MFA for affected accounts'],
        relatedLogs: attempts,
      });
    }
  }

  return threats;
}

export async function analyzeLogs(logs: LogRecord[]): Promise<ThreatEvent[]> {
  const iocs = extractIOCs(logs);
  const threats: ThreatEvent[] = [];
  const apiDetectedIOCs = new Set<string>();

  for (const ioc of iocs) {
    const apiResults = await queryAllAPIs(ioc.value, ioc.type);
    const maliciousCount = apiResults.filter(r => r.isMalicious).length;

    if (maliciousCount >= 2) {
      apiDetectedIOCs.add(ioc.value);
      const avgScore = apiResults.reduce((s, r) => s + r.threatScore, 0) / apiResults.length;
      const context = getContext(ioc, apiResults);
      const allCategories = apiResults.flatMap(r => r.categories);

      threats.push({
        id: `api-${ioc.type}-${ioc.value}`,
        severity: getSeverity(avgScore),
        title: context.title,
        description: `${context.title}. ${maliciousCount}/${apiResults.length} APIs confirm malicious activity. Average threat score: ${avgScore.toFixed(1)}/100`,
        category: context.category,
        detectionMethod: 'Threat Intelligence API',
        threatScore: avgScore,
        timestamp: ioc.relatedLogs[0]?.timestamp || new Date().toISOString(),
        iocs: [ioc.value],
        apiResults,
        affectedAssets: [...new Set(ioc.relatedLogs.flatMap(l => [l.ip, l.destination_ip, l.user].filter(Boolean)))] as string[],
        recommendedActions: context.actions,
        relatedLogs: ioc.relatedLogs,
      });
    }
  }

  const patternThreats = patternAnalysis(logs);
  for (const pt of patternThreats) {
    if (!pt.iocs.some(i => apiDetectedIOCs.has(i))) {
      threats.push(pt);
    }
  }

  threats.sort((a, b) => b.threatScore - a.threatScore);
  return threats;
}

export function getSampleLogs(): LogRecord[] {
  return [
    // Original user data (1 threat from IP 45.67.23.10)
    { "type": "login", "user": "admin", "ip": "45.67.23.10", "status": "FAILED", "timestamp": "2026-03-25T02:57:22.947926" },
    { "type": "login", "user": "admin", "ip": "45.67.23.10", "status": "FAILED", "timestamp": "2026-03-25T02:57:27.947926" },
    { "type": "login", "user": "admin", "ip": "45.67.23.10", "status": "FAILED", "timestamp": "2026-03-25T02:57:32.947926" },
    { "type": "login", "user": "admin", "ip": "45.67.23.10", "status": "FAILED", "timestamp": "2026-03-25T02:57:37.947926" },
    { "type": "network", "ip": "45.67.23.10", "domain": "unknown-server.com", "action": "ACCESS_LOGIN", "timestamp": "2026-03-25T02:58:22.947926" } as LogRecord,
    { "type": "url", "user": "emp1", "ip": "192.168.1.20", "domain": "fakebank-login.com", "timestamp": "2026-03-25T02:59:22.947926" },
    { "type": "file", "user": "emp1", "file_hash": "hash", "file_name": "dummy.pdf", "timestamp": "2026-03-25T03:00:22.947926" },
    { "type": "login", "user": "admin", "ip": "45.67.23.10", "status": "FAILED", "timestamp": "2026-03-25T03:01:45.642848" },
    { "type": "login", "user": "admin", "ip": "45.67.23.10", "status": "FAILED", "timestamp": "2026-03-25T03:01:50.642848" },
    { "type": "login", "user": "admin", "ip": "45.67.23.10", "status": "FAILED", "timestamp": "2026-03-25T03:01:55.642848" },
    { "type": "login", "user": "admin", "ip": "45.67.23.10", "status": "FAILED", "timestamp": "2026-03-25T03:02:00.642848" },
    { "type": "network", "ip": "45.67.23.10", "domain": "unknown-server.com", "action": "ACCESS_LOGIN", "timestamp": "2026-03-25T03:02:45.642848" } as LogRecord,
    { "type": "url", "user": "emp1", "ip": "192.168.1.20", "domain": "fakebank-login.com", "timestamp": "2026-03-25T03:03:45.642848" },
    { "type": "file", "user": "emp1", "file_hash": "3df79d34abbca99308e79cb94461c1893582604d68329a41fd4bec1885e6adb4", "file_name": "dummy.pdf", "timestamp": "2026-03-25T03:04:45.642848" },

    // Additional data to generate 10+ threats total

    // 2. Mock API Threat: 78.12.33.90 (Malicious IP)
    { "type": "network", "user": "server", "ip": "10.0.0.1", "destination_ip": "78.12.33.90", "port": 443, "timestamp": "2026-03-25T03:05:00" },
    
    // 3. Mock API Threat: 192.168.100.50 (Malicious IP)
    { "type": "network", "user": "server", "ip": "10.0.0.1", "destination_ip": "192.168.100.50", "port": 443, "timestamp": "2026-03-25T03:06:00" },
    
    // 4. Mock API Threat: malicious-botnet.com (Malicious Domain)
    { "type": "url", "user": "emp2", "ip": "10.0.0.2", "domain": "malicious-botnet.com", "timestamp": "2026-03-25T03:07:00" },
    
    // 5. Mock API Threat: evil-phishing.net (Malicious Domain)
    { "type": "url", "user": "emp3", "ip": "10.0.0.3", "domain": "evil-phishing.net", "timestamp": "2026-03-25T03:08:00" },
    
    // 6. Mock API Threat: abc123xyz456malwarehash (Malicious File)
    { "type": "file", "user": "emp4", "file_hash": "abc123xyz456malwarehash", "file_name": "payload.exe", "timestamp": "2026-03-25T03:09:00" },
    
    // 7. Pattern Threat: IP 111.111.111.111 (Brute Force - 3 failed logins)
    { "type": "login", "user": "root", "ip": "111.111.111.111", "status": "FAILED", "timestamp": "2026-03-25T03:10:01" },
    { "type": "login", "user": "root", "ip": "111.111.111.111", "status": "FAILED", "timestamp": "2026-03-25T03:10:02" },
    { "type": "login", "user": "root", "ip": "111.111.111.111", "status": "FAILED", "timestamp": "2026-03-25T03:10:03" },
    
    // 8. Pattern Threat: IP 112.112.112.112 (Brute Force - 3 failed logins)
    { "type": "login", "user": "admin", "ip": "112.112.112.112", "status": "FAILED", "timestamp": "2026-03-25T03:11:01" },
    { "type": "login", "user": "admin", "ip": "112.112.112.112", "status": "FAILED", "timestamp": "2026-03-25T03:11:02" },
    { "type": "login", "user": "admin", "ip": "112.112.112.112", "status": "FAILED", "timestamp": "2026-03-25T03:11:03" },

    // 9. Pattern Threat: IP 113.113.113.113 (Brute Force - 3 failed logins)
    { "type": "login", "user": "guest", "ip": "113.113.113.113", "status": "FAILED", "timestamp": "2026-03-25T03:12:01" },
    { "type": "login", "user": "guest", "ip": "113.113.113.113", "status": "FAILED", "timestamp": "2026-03-25T03:12:02" },
    { "type": "login", "user": "guest", "ip": "113.113.113.113", "status": "FAILED", "timestamp": "2026-03-25T03:12:03" },

    // 10. Pattern Threat: IP 114.114.114.114 (Brute Force - 3 failed logins)
    { "type": "login", "user": "test", "ip": "114.114.114.114", "status": "FAILED", "timestamp": "2026-03-25T03:13:01" },
    { "type": "login", "user": "test", "ip": "114.114.114.114", "status": "FAILED", "timestamp": "2026-03-25T03:13:02" },
    { "type": "login", "user": "test", "ip": "114.114.114.114", "status": "FAILED", "timestamp": "2026-03-25T03:13:03" },
    
    // 11. Pattern Threat: IP 115.115.115.115 (Brute Force - 3 failed logins)
    { "type": "login", "user": "sysadmin", "ip": "115.115.115.115", "status": "FAILED", "timestamp": "2026-03-25T03:14:01" },
    { "type": "login", "user": "sysadmin", "ip": "115.115.115.115", "status": "FAILED", "timestamp": "2026-03-25T03:14:02" },
    { "type": "login", "user": "sysadmin", "ip": "115.115.115.115", "status": "FAILED", "timestamp": "2026-03-25T03:14:03" }
  ];
}
