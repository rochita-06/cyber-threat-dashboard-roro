"""IOC enrichment for the IOC Search page.

GET  /ioc/enrich/{ioc}        -> aggregated enrichment for an IP/domain/hash
POST /enrichment/analyze      -> same, body {ioc|value, type}

Returns a flat dict the frontend's mapEnrichResponse already understands, plus
a `sources` array for richer per-source cards.
"""
from __future__ import annotations

import httpx
from fastapi import APIRouter
from pydantic import BaseModel

from db import from_json, get_conn, to_json
from detection import classify_ioc
from intel_sources import (_TIMEOUT, abuseipdb, ipwhois, threatfox,
                           urlhaus_host, virustotal)

router = APIRouter()


class AnalyzeBody(BaseModel):
    ioc: str | None = None
    value: str | None = None
    type: str | None = None


def _cache_get(ioc: str) -> dict | None:
    with get_conn() as conn:
        row = conn.execute(
            "SELECT payload FROM enrichment WHERE ioc=? AND fetched_at > datetime('now','-1 hour')",
            (ioc,),
        ).fetchone()
    return from_json(row["payload"], None) if row else None


def _cache_put(ioc: str, typ: str, payload: dict) -> None:
    with get_conn() as conn:
        conn.execute(
            "INSERT OR REPLACE INTO enrichment (ioc,type,payload,fetched_at) VALUES (?,?,?,datetime('now'))",
            (ioc, typ, to_json(payload)),
        )


async def _enrich(ioc: str) -> dict:
    cached = _cache_get(ioc)
    if cached:
        return cached

    typ = classify_ioc(ioc)
    sources: list[dict] = []
    confidence = 0
    abuse_reports = 0
    vt_malicious = 0
    vt_total = 0
    geo: dict = {}

    async with httpx.AsyncClient(timeout=_TIMEOUT) as client:
        if typ == "ip":
            g = await ipwhois(client, ioc)
            if g:
                geo = g
                sources.append({
                    "source": "ipwho.is (Geo/ASN)", "isMalicious": False, "threatScore": 0,
                    "categories": [g.get("asn_org")] if g.get("asn_org") else [],
                    "country": g.get("country"), "city": g.get("city"),
                    "region": g.get("region"), "isp": g.get("isp"), "asn": g.get("asn"),
                })
            ab = await abuseipdb(client, ioc)
            if ab:
                confidence = ab.get("score", 0)
                abuse_reports = ab.get("abuse_reports", 0)
                sources.append({
                    "source": "AbuseIPDB", "isMalicious": ab.get("malicious", False),
                    "threatScore": ab.get("score", 0),
                    "categories": [ab.get("usage_type")] if ab.get("usage_type") else [],
                    "abuseReports": abuse_reports, "country": ab.get("country"),
                })

        tf = await threatfox(client, ioc)
        if tf:
            sources.append({
                "source": "abuse.ch ThreatFox", "isMalicious": True,
                "threatScore": tf.get("confidence", 75),
                "categories": [c for c in [tf.get("malware"), tf.get("threat_type")] if c],
            })
            confidence = max(confidence, tf.get("confidence", 75))

        if typ in ("domain", "url"):
            uh = await urlhaus_host(client, ioc)
            if uh:
                sources.append({
                    "source": "abuse.ch URLhaus", "isMalicious": True, "threatScore": 80,
                    "categories": [uh.get("threat")] if uh.get("threat") else [],
                })

        vt = await virustotal(client, ioc, typ)
        if vt:
            vt_malicious = vt.get("vt_malicious", 0)
            vt_total = vt.get("vt_total", 0)
            sources.append({
                "source": "VirusTotal", "isMalicious": vt.get("malicious", False),
                "threatScore": vt.get("score", 0),
                "categories": ["Flagged by AV engines"] if vt.get("malicious") else [],
                "vtMalicious": vt_malicious, "vtTotal": vt_total,
            })

    malicious = any(s.get("isMalicious") for s in sources)
    scored = [s["threatScore"] for s in sources if s.get("threatScore")]
    avg = round(sum(scored) / len(scored)) if scored else 0

    payload = {
        "ioc": ioc, "type": typ,
        "confidence": confidence, "severity": _sev(avg),
        "abuse_reports": abuse_reports, "vt_malicious": vt_malicious,
        "vt_total_engines": vt_total,
        "country": geo.get("country"), "city": geo.get("city"),
        "region": geo.get("region"), "isp": geo.get("isp"),
        "org": geo.get("org"), "timezone": None,
        "lat": geo.get("lat"), "lng": geo.get("lng"),
        "whois": {"asn": (geo.get("asn") or "").replace("AS", "") or None,
                  "asn_description": geo.get("asn_org"), "org": geo.get("org"),
                  "country": geo.get("country")},
        "overall_malicious": malicious, "avg_score": avg,
        "sources": sources,
    }
    _cache_put(ioc, typ, payload)
    return payload


def _sev(score: int) -> str:
    if score >= 85:
        return "critical"
    if score >= 70:
        return "high"
    if score >= 40:
        return "medium"
    return "low"


@router.get("/ioc/enrich/{ioc}")
async def enrich_ip(ioc: str):
    return await _enrich(ioc)


@router.post("/enrichment/analyze")
async def enrich_analyze(body: AnalyzeBody):
    ioc = (body.ioc or body.value or "").strip()
    if not ioc:
        return {"error": "no ioc provided"}
    return await _enrich(ioc)
