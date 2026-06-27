"""POST /ingest — accept log records, run detection + intel correlation,
persist logs/threats/IOCs, return the detected threats."""
from __future__ import annotations

import httpx
from fastapi import APIRouter
from pydantic import BaseModel

import detection
from db import from_json, get_conn, to_json
from intel_sources import _TIMEOUT, abuseipdb, threatfox, urlhaus_host, virustotal

router = APIRouter()


class IngestBody(BaseModel):
    logs: list[dict]


def _store_logs(logs: list[dict]) -> None:
    with get_conn() as conn:
        for l in logs:
            conn.execute(
                """INSERT INTO logs (type,user,ip,status,domain,url,file_hash,file_name,timestamp,raw)
                   VALUES (?,?,?,?,?,?,?,?,?,?)""",
                (l.get("type"), l.get("user"), l.get("ip"), l.get("status"),
                 l.get("domain"), l.get("url"), l.get("file_hash") or l.get("hash"),
                 l.get("file_name"), l.get("timestamp"), to_json(l)),
            )


def _store_threats(threats: list[dict]) -> None:
    with get_conn() as conn:
        for t in threats:
            conn.execute(
                """INSERT OR REPLACE INTO threats
                   (id,severity,title,description,category,detection_method,threat_score,
                    timestamp,iocs,affected_assets,recommended,source_ip)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
                (t["id"], t["severity"], t["title"], t.get("description", ""), t["category"],
                 t["detection_method"], t["threat_score"], t["timestamp"],
                 to_json(t.get("iocs", [])), to_json(t.get("affected_assets", [])),
                 to_json(t.get("recommended", [])), t.get("source_ip")),
            )


def _store_iocs(iocs: dict) -> None:
    with get_conn() as conn:
        for value, meta in iocs.items():
            conn.execute(
                """INSERT INTO iocs (value,type,hits) VALUES (?,?,1)
                   ON CONFLICT(value) DO UPDATE SET hits = hits + 1""",
                (value, meta["type"]),
            )


async def _intel_verdicts(iocs: dict) -> dict[str, dict]:
    """Query live intel for each distinct IOC, build a malicious/score verdict."""
    verdicts: dict[str, dict] = {}
    async with httpx.AsyncClient(timeout=_TIMEOUT) as client:
        for value, meta in iocs.items():
            typ = meta["type"]
            sources_hit = 0
            scores: list[float] = []
            cats: list[str] = []
            malicious = False

            tf = await threatfox(client, value)
            if tf and tf.get("malicious"):
                malicious = True
                sources_hit += 1
                scores.append(tf.get("confidence", 75))
                if tf.get("malware"):
                    cats.append(tf["malware"])

            if typ in ("domain", "url"):
                uh = await urlhaus_host(client, value)
                if uh and uh.get("malicious"):
                    malicious = True
                    sources_hit += 1
                    scores.append(80)
                    if uh.get("threat"):
                        cats.append(uh["threat"])

            vt = await virustotal(client, value, typ)
            if vt:
                sources_hit += 1 if vt.get("malicious") else 0
                if vt.get("malicious"):
                    malicious = True
                    scores.append(vt.get("score", 70))

            if typ == "ip":
                ab = await abuseipdb(client, value)
                if ab and ab.get("malicious"):
                    malicious = True
                    sources_hit += 1
                    scores.append(ab.get("score", 50))

            verdicts[value] = {
                "malicious": malicious,
                "score": (sum(scores) / len(scores)) if scores else 0,
                "sources": max(sources_hit, 1 if malicious else 0),
                "categories": cats,
            }
    return verdicts


@router.post("/ingest")
async def ingest(body: IngestBody):
    logs = body.logs or []
    _store_logs(logs)

    iocs = detection.extract_iocs(logs)
    _store_iocs(iocs)

    verdicts = await _intel_verdicts(iocs)

    threats = detection.correlate_with_intel(iocs, verdicts)
    intel_iocs = {t["iocs"][0] for t in threats if t.get("iocs")}
    for pt in detection.pattern_analysis(logs):
        if not (set(pt["iocs"]) & intel_iocs):
            threats.append(pt)

    threats.sort(key=lambda t: t["threat_score"], reverse=True)
    _store_threats(threats)

    return {
        "message": "Logs analyzed",
        "ingested": len(logs),
        "alerts_created": len(threats),
        "alerts": [
            {
                "id": t["id"], "message": t["title"], "description": t.get("description", ""),
                "severity": t["severity"], "correlation_type": t["category"],
                "detectionMethod": t["detection_method"], "risk_score": t["threat_score"],
                "timestamp": t["timestamp"], "iocs": t.get("iocs", []),
                "suggested_action": (t.get("recommended") or [None])[0],
            }
            for t in threats
        ],
    }
