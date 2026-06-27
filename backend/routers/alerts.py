"""Real-time alerting — poll for recent high-severity threats.

GET /alerts            -> recent CRITICAL/HIGH threats (newest first)
GET /alerts/since/{ts} -> threats created after an ISO/db timestamp (for polling)
"""
from __future__ import annotations

from fastapi import APIRouter

from db import from_json, get_conn

router = APIRouter()


def _row_to_alert(r) -> dict:
    return {
        "id": r["id"], "message": r["title"], "description": r["description"],
        "severity": r["severity"], "correlation_type": r["category"],
        "detectionMethod": r["detection_method"], "risk_score": r["threat_score"],
        "timestamp": r["timestamp"], "iocs": from_json(r["iocs"], []),
        "created_at": r["created_at"],
    }


@router.get("/alerts")
def alerts():
    with get_conn() as conn:
        rows = conn.execute(
            """SELECT * FROM threats
               WHERE severity IN ('CRITICAL','HIGH')
               ORDER BY created_at DESC LIMIT 25"""
        ).fetchall()
    return {"alerts": [_row_to_alert(r) for r in rows], "count": len(rows)}


@router.get("/alerts/since/{ts}")
def alerts_since(ts: str):
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT * FROM threats WHERE created_at > ? ORDER BY created_at DESC",
            (ts,),
        ).fetchall()
    return {"alerts": [_row_to_alert(r) for r in rows], "count": len(rows)}
