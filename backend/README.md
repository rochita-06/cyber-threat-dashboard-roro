# ThreatLens CTI Backend

FastAPI + SQLite backend for the Cyber Threat Intelligence platform. Provides
**real** threat intelligence — log ingestion & detection, IOC enrichment,
live OSINT feed aggregation, geo heat-mapping, heuristic prediction, and alerting.

## What's real (no setup required)

These work out of the box with **no API keys** — they use free, keyless sources:

| Feature | Live source |
|---|---|
| IOC enrichment (IP geo / ASN / org) | [ipwho.is](https://ipwho.is) — keyless, 60 req/min |
| Threat feeds (live malicious URLs) | [abuse.ch URLhaus](https://urlhaus.abuse.ch) recent feed — keyless |
| IOC reputation lookup | [abuse.ch ThreatFox](https://threatfox.abuse.ch) search — keyless |
| Log ingestion + threat detection | Server-side rules engine, persisted in SQLite |
| Heat map | Real geolocation of detected threat source IPs |
| Predictions | Honest heuristic forecast from real threat history |
| Alerting | Poll endpoint over persisted high-severity threats |

## Optional upgrades (free, ~2 min each)

Add these keys to unlock extra intel sources. The app **auto-detects** them —
no code change needed. Without them, the keyless sources above are used.

1. **VirusTotal** — file/URL/IP/domain reputation across 70+ AV engines
   - Sign up: <https://www.virustotal.com/gui/join-us> (free, email-verified)
   - Get key: <https://www.virustotal.com/gui/my-apikey>
2. **AbuseIPDB** — IP abuse confidence score + report history
   - Sign up: <https://www.abuseipdb.com/register> (free, email-verified, 1000 checks/day)
   - Get key: account → **API** tab
3. **abuse.ch Auth-Key** — unlocks ThreatFox *bulk* feed export (not just search)
   - Get key: <https://auth.abuse.ch> (free)
4. **AI Assistant (LLM)** — powers the chatbot with a real model (Groq/OpenAI/Gemini)
   - Easiest: open the **AI Assistant** page → ⚙ settings → pick provider, paste key
     (stored only in your browser). Or set `GROQ_API_KEY` / `OPENAI_API_KEY` /
     `GEMINI_API_KEY` in `.env`.
   - Free & fast: Groq — <https://console.groq.com/keys>
   - Without a key the assistant runs in scripted **demo mode**.

Copy `.env.example` to `.env` and paste whichever keys you have:

```bash
cp .env.example .env
# then edit .env
```

## Run

```bash
cd backend
python -m pip install -r requirements.txt
uvicorn main:app --reload --port 8000
```

Backend runs at <http://localhost:8000>. Interactive API docs: <http://localhost:8000/docs>.

The frontend reads `VITE_API_URL` (defaults to `http://localhost:8000`). To point
the deployed frontend at a deployed backend, set that env var at build time.

## Endpoints

| Method | Path | Purpose |
|---|---|---|
| GET | `/health` | Status + which premium sources are active |
| POST | `/ingest` | Ingest logs → detect → persist → return alerts |
| GET | `/threats` | All detected threats |
| GET | `/metrics` | Dashboard metrics (counts, detection rate) |
| GET | `/ioc/enrich/{ioc}` | Enrich an IP/domain/hash |
| POST | `/enrichment/analyze` | Enrich (body: `{ioc, type}`) |
| GET | `/feeds` | Live feed sources + recent ingested IOCs |
| GET | `/heatmap` | Geo-bucketed threat origins |
| GET | `/predictions` | Heuristic threat forecast |
| GET | `/alerts` | Recent high-severity alerts (poll) |
| GET | `/alerts/since/{ts}` | Alerts after a timestamp (poll) |

## Notes

- **Detection is honest.** Fictional demo IPs (e.g. `45.67.23.10`) are correctly
  *not* flagged by external intel — only the pattern engine (brute force) fires on
  them. Real malicious IOCs from the feeds *are* flagged. Nothing is faked.
- **Predictions are labelled `heuristic`**, not a trained ML model — by design.
- SQLite file `cti.db` is created on first run (gitignored).
