"""ThreatLens CTI backend — FastAPI + SQLite.

Real, mostly-keyless threat intelligence:
  - IP geolocation / ASN via ipwho.is (keyless)
  - Malware IOC reputation via abuse.ch ThreatFox / URLhaus
  - Optional VirusTotal / AbuseIPDB when keys are configured
  - Server-side log ingestion, detection, persistence

Run:  uvicorn main:app --reload --port 8000
"""
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from config import settings
from db import init_db
from routers import alerts, chat, enrichment, feeds, ingest, intel


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    yield


app = FastAPI(
    title="ThreatLens CTI API",
    version="1.0.0",
    description="Cyber Threat Intelligence aggregation backend",
    lifespan=lifespan,
)

origins = ["*"] if settings.cors_origins.strip() == "*" else [
    o.strip() for o in settings.cors_origins.split(",") if o.strip()
]
app.add_middleware(
    CORSMiddleware,
    allow_origins=origins,
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(ingest.router, tags=["ingest"])
app.include_router(intel.router, tags=["intel"])
app.include_router(enrichment.router, tags=["enrichment"])
app.include_router(feeds.router, tags=["feeds"])
app.include_router(alerts.router, tags=["alerts"])
app.include_router(chat.router, tags=["chat"])


@app.get("/health", tags=["meta"])
def health():
    return {
        "status": "ok",
        "service": "threatlens-cti",
        "premium_sources": {
            "virustotal": bool(settings.vt_api_key),
            "abuseipdb": bool(settings.abuseipdb_key),
            "abusech": bool(settings.abusech_auth_key),
        },
        "keyless_sources": ["ipwho.is", "abuse.ch ThreatFox", "abuse.ch URLhaus"],
    }
