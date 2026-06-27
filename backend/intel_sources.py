"""Live threat-intelligence source integrations.

All functions are async and defensive: a network failure or rate-limit on one
source never breaks the request — it returns an empty/неutral result and the
caller aggregates whatever succeeded.

Keyless (always on):
  - ipwho.is            IP geolocation, ASN, org, country/city
  - abuse.ch ThreatFox  IOC reputation (ip/domain/url/hash) [Auth-Key optional]
  - abuse.ch URLhaus    malicious URL/host lookup

Key-gated (used only if configured):
  - VirusTotal          file/url/ip/domain reputation
  - AbuseIPDB           IP abuse confidence
"""
from __future__ import annotations

import httpx

from config import settings

_TIMEOUT = httpx.Timeout(settings.http_timeout)


async def _get(client: httpx.AsyncClient, url: str, **kw):
    try:
        r = await client.get(url, **kw)
        if r.status_code == 200:
            return r.json()
    except Exception:
        pass
    return None


async def _post(client: httpx.AsyncClient, url: str, **kw):
    try:
        r = await client.post(url, **kw)
        if r.status_code == 200:
            return r.json()
    except Exception:
        pass
    return None


# ---------------------------------------------------------------- ipwho.is ----
async def ipwhois(client: httpx.AsyncClient, ip: str) -> dict | None:
    """Keyless IP geolocation + ASN. ~60 req/min free, HTTPS."""
    data = await _get(client, f"https://ipwho.is/{ip}")
    if not data or not data.get("success", True):
        return None
    conn = data.get("connection") or {}
    return {
        "source": "ipwho.is",
        "country": data.get("country"),
        "country_code": data.get("country_code"),
        "region": data.get("region"),
        "city": data.get("city"),
        "lat": data.get("latitude"),
        "lng": data.get("longitude"),
        "isp": conn.get("isp"),
        "org": conn.get("org"),
        "asn": f"AS{conn.get('asn')}" if conn.get("asn") else None,
        "asn_org": conn.get("org"),
    }


# ---------------------------------------------------------- abuse.ch ThreatFox ----
async def threatfox(client: httpx.AsyncClient, ioc: str) -> dict | None:
    """Search ThreatFox for an IOC. Returns reputation if found."""
    headers = {}
    if settings.abusech_auth_key:
        headers["Auth-Key"] = settings.abusech_auth_key
    body = {"query": "search_ioc", "search_term": ioc}
    data = await _post(client, "https://threatfox-api.abuse.ch/api/v1/",
                       json=body, headers=headers)
    if not data or data.get("query_status") != "ok":
        return None
    rows = data.get("data") or []
    if not rows:
        return None
    first = rows[0]
    return {
        "source": "abuse.ch ThreatFox",
        "malicious": True,
        "malware": first.get("malware_printable") or first.get("threat_type_desc"),
        "threat_type": first.get("threat_type"),
        "confidence": int(first.get("confidence_level") or 75),
        "tags": first.get("tags") or [],
        "first_seen": first.get("first_seen"),
    }


# ------------------------------------------------------------ abuse.ch URLhaus ----
async def urlhaus_host(client: httpx.AsyncClient, host: str) -> dict | None:
    """Look up a host/domain in URLhaus."""
    data = await _post(client, "https://urlhaus-api.abuse.ch/v1/host/",
                       data={"host": host})
    if not data or data.get("query_status") != "ok":
        return None
    urls = data.get("urls") or []
    online = [u for u in urls if u.get("url_status") == "online"]
    if not urls:
        return None
    return {
        "source": "abuse.ch URLhaus",
        "malicious": True,
        "url_count": len(urls),
        "online_count": len(online),
        "threat": (urls[0].get("threat") if urls else None),
    }


# ----------------------------------------------------------------- VirusTotal ----
async def virustotal(client: httpx.AsyncClient, ioc: str, ioc_type: str) -> dict | None:
    """Only runs if VT_API_KEY is set."""
    if not settings.vt_api_key:
        return None
    path = {"ip": "ip_addresses", "domain": "domains", "hash": "files", "url": "urls"}.get(ioc_type)
    if not path:
        return None
    headers = {"x-apikey": settings.vt_api_key}
    data = await _get(client, f"https://www.virustotal.com/api/v3/{path}/{ioc}", headers=headers)
    if not data:
        return None
    stats = (((data.get("data") or {}).get("attributes") or {}).get("last_analysis_stats") or {})
    malicious = int(stats.get("malicious", 0))
    total = sum(int(v) for v in stats.values()) or 0
    return {
        "source": "VirusTotal",
        "malicious": malicious > 0,
        "vt_malicious": malicious,
        "vt_total": total,
        "score": round(malicious / total * 100) if total else 0,
    }


# ------------------------------------------------------------------- AbuseIPDB ----
async def abuseipdb(client: httpx.AsyncClient, ip: str) -> dict | None:
    """Only runs if ABUSEIPDB_KEY is set."""
    if not settings.abuseipdb_key:
        return None
    headers = {"Key": settings.abuseipdb_key, "Accept": "application/json"}
    data = await _get(client, "https://api.abuseipdb.com/api/v2/check",
                      headers=headers, params={"ipAddress": ip, "maxAgeInDays": 90})
    if not data:
        return None
    d = data.get("data") or {}
    score = int(d.get("abuseConfidenceScore", 0))
    return {
        "source": "AbuseIPDB",
        "malicious": score >= 25,
        "score": score,
        "abuse_reports": int(d.get("totalReports", 0)),
        "country": d.get("countryCode"),
        "usage_type": d.get("usageType"),
        "isp": d.get("isp"),
    }
