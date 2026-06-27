"""Server-side threat detection — ported from the original in-browser analyzer,
now running on persisted logs and combining with live intel enrichment.

Two detection paths:
  1. Pattern analysis  — brute-force (>=3 failed logins/IP), C2 beaconing, etc.
  2. Intel correlation — IOCs confirmed malicious by external feeds/enrichment.
"""
from __future__ import annotations

import re
from collections import defaultdict
from datetime import datetime, timezone
from typing import Any

IP_RE = re.compile(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$")
HASH_RE = re.compile(r"^[a-fA-F0-9]{32,64}$")


def classify_ioc(value: str) -> str:
    if not value:
        return "unknown"
    if IP_RE.match(value):
        return "ip"
    if HASH_RE.match(value):
        return "hash"
    if value.startswith("http"):
        return "url"
    return "domain"


def severity_from_score(score: float) -> str:
    if score >= 85:
        return "CRITICAL"
    if score >= 70:
        return "HIGH"
    if score >= 50:
        return "MEDIUM"
    return "LOW"


def extract_iocs(logs: list[dict]) -> dict[str, dict]:
    """Return {value: {type, related_logs:[...]}} across all logs."""
    iocs: dict[str, dict] = {}

    def add(value: str | None, typ: str, log: dict):
        if not value:
            return
        entry = iocs.setdefault(value, {"value": value, "type": typ, "related_logs": []})
        entry["related_logs"].append(log)

    for log in logs:
        add(log.get("ip"), "ip", log)
        add(log.get("destination_ip"), "ip", log)
        add(log.get("domain"), "domain", log)
        if log.get("url"):
            m = re.sub(r"^https?://", "", str(log["url"])).split("/")[0]
            add(m, "domain", log)
        add(log.get("file_hash") or log.get("hash"), "hash", log)
    return iocs


def _context(ioc: dict) -> dict:
    related = ioc["related_logs"]
    failed_logins = sum(1 for l in related if l.get("type") == "login" and l.get("status") == "FAILED")
    has_network = any(l.get("type") == "network" for l in related)

    if ioc["type"] == "ip":
        if failed_logins >= 3:
            return {
                "category": "Brute Force Attack",
                "title": f"Malicious IP {ioc['value']} — Brute Force Detected",
                "actions": ["Block IP at firewall immediately", "Reset affected user credentials",
                            "Enable account lockout policies", "Review all access from this IP"],
            }
        if has_network:
            return {
                "category": "Command & Control",
                "title": f"Malicious IP {ioc['value']} — C2 Communication",
                "actions": ["Isolate affected systems", "Block IP at network perimeter",
                            "Scan for persistence mechanisms", "Conduct forensic analysis"],
            }
        return {
            "category": "Suspicious IP",
            "title": f"Malicious IP Activity: {ioc['value']}",
            "actions": ["Monitor IP traffic closely", "Block if confirmed malicious",
                        "Review related user accounts"],
        }
    if ioc["type"] == "domain":
        return {
            "category": "Malicious Domain",
            "title": f"Known Malicious Domain Accessed: {ioc['value']}",
            "actions": ["Block domain organization-wide", "Contact affected users immediately",
                        "Check for credential theft", "Scan systems for malware"],
        }
    fname = next((l.get("file_name") for l in related if l.get("file_name")), "unknown")
    return {
        "category": "Malware Detection",
        "title": f"Malicious File Detected: {fname}",
        "actions": ["Quarantine affected file immediately", "Scan all endpoints for this hash",
                    "Block hash in EDR solution", "Investigate file origin"],
    }


def pattern_analysis(logs: list[dict]) -> list[dict]:
    """Brute-force detection: >=3 failed logins from the same IP."""
    threats: list[dict] = []
    attempts: dict[str, list[dict]] = defaultdict(list)
    for log in logs:
        if log.get("type") == "login" and log.get("status") == "FAILED" and log.get("ip"):
            attempts[log["ip"]].append(log)

    for ip, atts in attempts.items():
        if len(atts) >= 3:
            threats.append({
                "id": f"pattern-bf-{ip}",
                "severity": "MEDIUM",
                "title": f"Potential Brute Force from {ip}",
                "description": f"{len(atts)} failed login attempts detected from {ip}",
                "category": "Brute Force Attack",
                "detection_method": "Pattern Analysis",
                "threat_score": 45 + len(atts) * 5,
                "timestamp": atts[-1].get("timestamp") or _now(),
                "iocs": [ip],
                "affected_assets": sorted({a.get("user") for a in atts if a.get("user")}),
                "recommended": ["Monitor IP activity", "Enforce rate limiting", "Enable MFA for affected accounts"],
                "source_ip": ip,
            })
    return threats


def correlate_with_intel(iocs: dict[str, dict], verdicts: dict[str, dict]) -> list[dict]:
    """Build threats for IOCs that external intel flagged malicious.

    verdicts: {ioc_value: {"malicious": bool, "score": float, "sources": int,
                           "categories": [...]}}
    """
    threats: list[dict] = []
    for value, ioc in iocs.items():
        v = verdicts.get(value)
        if not v or not v.get("malicious"):
            continue
        score = float(v.get("score", 60))
        ctx = _context(ioc)
        first_ts = ioc["related_logs"][0].get("timestamp") if ioc["related_logs"] else _now()
        threats.append({
            "id": f"intel-{ioc['type']}-{value}",
            "severity": severity_from_score(score),
            "title": ctx["title"],
            "description": f"{ctx['title']}. Confirmed by {v.get('sources', 1)} intel source(s). "
                           f"Threat score: {score:.0f}/100.",
            "category": ctx["category"],
            "detection_method": "Threat Intelligence",
            "threat_score": score,
            "timestamp": first_ts or _now(),
            "iocs": [value],
            "affected_assets": sorted({
                a for l in ioc["related_logs"]
                for a in (l.get("ip"), l.get("destination_ip"), l.get("user")) if a
            }),
            "recommended": ctx["actions"],
            "source_ip": value if ioc["type"] == "ip" else None,
        })
    return threats


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()
