"""Threat feeds aggregation — real recent IOCs from abuse.ch ThreatFox.

GET /feeds        -> feed source status + recently ingested IOCs (live)
"""
from __future__ import annotations

import httpx
from fastapi import APIRouter

from config import settings
from db import get_conn

router = APIRouter()


async def _threatfox_recent(client: httpx.AsyncClient, days: int = 1) -> list[dict]:
    """ThreatFox bulk export — requires a (free) Auth-Key. Empty list without one."""
    if not settings.abusech_auth_key:
        return []
    headers = {"Auth-Key": settings.abusech_auth_key}
    try:
        r = await client.post("https://threatfox-api.abuse.ch/api/v1/",
                              json={"query": "get_iocs", "days": days}, headers=headers)
        if r.status_code != 200:
            return []
        data = r.json()
        if data.get("query_status") != "ok":
            return []
        return data.get("data") or []
    except Exception:
        return []


async def _urlhaus_recent(client: httpx.AsyncClient, limit: int = 60) -> list[dict]:
    """Keyless live feed of recently-seen malicious URLs from abuse.ch URLhaus."""
    try:
        r = await client.get("https://urlhaus.abuse.ch/downloads/json_recent/")
        if r.status_code != 200:
            return []
        payload = r.json()
        out: list[dict] = []
        for entries in payload.values():
            for e in entries:
                host = e.get("host") or e.get("url", "")
                out.append({
                    "ioc": host or e.get("url"),
                    "ioc_type": "URL" if not e.get("host") else "Domain",
                    "threat": (e.get("threat") or "malware").replace("_", " ").title(),
                    "confidence": 90 if e.get("url_status") == "online" else 60,
                    "first_seen": e.get("date_added") or e.get("dateadded"),
                })
                if len(out) >= limit:
                    return out
        return out
    except Exception:
        return []


def _persist(feed: str, items: list[dict]) -> None:
    with get_conn() as conn:
        for it in items:
            conn.execute(
                """INSERT OR IGNORE INTO feed_items
                   (feed,ioc,ioc_type,threat,confidence,first_seen) VALUES (?,?,?,?,?,?)""",
                (feed, it["ioc"], it["ioc_type"], it["threat"], it["confidence"], it["first_seen"]),
            )


@router.get("/feeds")
async def feeds():
    async with httpx.AsyncClient(timeout=30.0, follow_redirects=True) as client:
        # ThreatFox first (richer, if key present), else keyless URLhaus live feed.
        raw_tf = await _threatfox_recent(client, days=1)
        items: list[dict] = []
        for row in raw_tf[:60]:
            items.append({
                "ioc": row.get("ioc"),
                "ioc_type": (row.get("ioc_type") or "").replace("_", " ").title() or "Unknown",
                "threat": row.get("malware_printable") or row.get("threat_type_desc") or "Malicious",
                "confidence": int(row.get("confidence_level") or 75),
                "first_seen": row.get("first_seen"),
            })
        urlhaus_items = await _urlhaus_recent(client, limit=60)

    primary_feed = "abuse.ch ThreatFox" if items else "abuse.ch URLhaus"
    if not items:
        items = urlhaus_items
    if items:
        _persist(primary_feed, items)

    tf_live = bool(raw_tf)
    uh_count = len(urlhaus_items)
    sources = [
        {"id": "1", "name": "abuse.ch ThreatFox",
         "status": "active" if tf_live else "offline",
         "lastSync": "Just now" if tf_live else "key required",
         "iocCount": len(raw_tf), "categories": ["IP", "Domain", "Hash", "URL"]},
        {"id": "2", "name": "abuse.ch URLhaus", "status": "active" if uh_count else "degraded",
         "lastSync": "Just now", "iocCount": uh_count, "categories": ["URL", "Domain"]},
        {"id": "3", "name": "ipwho.is Geo/ASN", "status": "active",
         "lastSync": "Just now", "iocCount": 0, "categories": ["IP", "ASN"]},
        {"id": "4", "name": "VirusTotal", "status": "active" if settings.vt_api_key else "offline",
         "lastSync": "—", "iocCount": 0, "categories": ["Hash", "Domain", "URL"]},
        {"id": "5", "name": "AbuseIPDB", "status": "active" if settings.abuseipdb_key else "offline",
         "lastSync": "—", "iocCount": 0, "categories": ["IP"]},
        {"id": "6", "name": "CERT-In Advisory", "status": "degraded",
         "lastSync": "—", "iocCount": 0, "categories": ["CVE", "Advisory"]},
    ]

    recent = [
        {"value": it["ioc"], "type": it["ioc_type"], "source": "abuse.ch ThreatFox",
         "severity": "HIGH" if it["confidence"] >= 75 else "MEDIUM",
         "time": it.get("first_seen") or "recent"}
        for it in items[:12]
    ]
    return {"feeds": sources, "iocs": recent, "alerts_today": len(items)}
