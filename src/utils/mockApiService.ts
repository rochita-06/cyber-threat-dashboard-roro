export interface ApiResult {
  source: string;
  isMalicious: boolean;
  threatScore: number;
  categories: string[];
  country?: string;
  asn?: string;
  city?: string;
}

const delay = (ms: number) => new Promise(resolve => setTimeout(resolve, ms));

export async function queryAlienVaultOTX(ioc: string, type: string): Promise<ApiResult> {
  await delay(200 + Math.random() * 300);
  const maliciousIPs = ['45.67.23.10', '78.12.33.90', '192.168.100.50'];
  const maliciousDomains = ['malicious-botnet.com', 'evil-phishing.net', 'darkweb-market.onion'];
  const maliciousHashes = ['abc123xyz456malwarehash', 'def789hash'];

  const isMalicious = [...maliciousIPs, ...maliciousDomains, ...maliciousHashes].includes(ioc);
  const score = isMalicious ? 75 + Math.random() * 20 : 10 + Math.random() * 25;
  const cats = isMalicious
    ? type === 'domain' ? ['Malware', 'Phishing'] : type === 'hash' ? ['Malware', 'Trojan'] : ['Brute Force', 'Scanner']
    : [];

  return { source: 'AlienVault OTX', isMalicious, threatScore: Math.round(score), categories: cats };
}

export async function queryVirusTotal(ioc: string, type: string): Promise<ApiResult> {
  await delay(250 + Math.random() * 350);
  const maliciousIPs = ['45.67.23.10', '78.12.33.90'];
  const maliciousDomains = ['malicious-botnet.com', 'evil-phishing.net'];
  const maliciousHashes = ['abc123xyz456malwarehash'];

  const isMalicious = [...maliciousIPs, ...maliciousDomains, ...maliciousHashes].includes(ioc);
  const score = isMalicious ? 80 + Math.random() * 18 : 5 + Math.random() * 20;
  const cats = isMalicious
    ? type === 'domain' ? ['Phishing', 'Malware Distribution'] : type === 'hash' ? ['Trojan', 'Ransomware'] : ['Malicious IP', 'Botnet']
    : [];

  return { source: 'VirusTotal', isMalicious, threatScore: Math.round(score), categories: cats };
}

export async function queryAbuseIPDB(ioc: string): Promise<ApiResult> {
  await delay(150 + Math.random() * 250);
  const maliciousIPs = ['45.67.23.10', '78.12.33.90', '192.168.100.50'];
  const isMalicious = maliciousIPs.includes(ioc);
  const score = isMalicious ? 70 + Math.random() * 25 : 5 + Math.random() * 15;

  return {
    source: 'AbuseIPDB',
    isMalicious,
    threatScore: Math.round(score),
    categories: isMalicious ? ['SSH Brute Force', 'Web Attack'] : [],
    country: isMalicious ? 'RU' : 'US',
  };
}

export async function queryIPInfo(ioc: string): Promise<ApiResult> {
  await delay(100 + Math.random() * 200);
  const maliciousIPs = ['45.67.23.10', '78.12.33.90'];
  const isMalicious = maliciousIPs.includes(ioc);

  return {
    source: 'IPInfo',
    isMalicious,
    threatScore: isMalicious ? 60 + Math.random() * 30 : 0,
    categories: [],
    country: isMalicious ? 'RU' : 'US',
    city: isMalicious ? 'Moscow' : 'New York',
    asn: isMalicious ? 'AS12345 EvilHost' : 'AS15169 Google',
  };
}

export async function queryAllAPIs(ioc: string, type: string): Promise<ApiResult[]> {
  const queries: Promise<ApiResult>[] = [
    queryAlienVaultOTX(ioc, type),
    queryVirusTotal(ioc, type),
  ];
  if (type === 'ip') {
    queries.push(queryAbuseIPDB(ioc));
    queries.push(queryIPInfo(ioc));
  }
  return Promise.all(queries);
}
