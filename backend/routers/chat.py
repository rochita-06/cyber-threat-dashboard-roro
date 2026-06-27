"""AI Assistant chat endpoint.

Supports Groq, OpenAI, and Google Gemini. The API key/provider can come from:
  1. Per-request headers (X-LLM-Provider / X-LLM-Key) — set in the in-app panel
  2. backend .env (LLM_PROVIDER / <PROVIDER>_API_KEY)

If no key is available anywhere, returns {"llm": false} and the frontend falls
back to its built-in scripted assistant — so the demo always works.

Real threat context (recent detected threats + counts) is injected into the
system prompt so answers reflect the actual platform state, not generic text.
"""
from __future__ import annotations

import httpx
from fastapi import APIRouter, Header
from pydantic import BaseModel

from config import settings
from db import from_json, get_conn

router = APIRouter()


class ChatMessage(BaseModel):
    role: str
    content: str


class ChatBody(BaseModel):
    messages: list[ChatMessage]
    provider: str | None = None  # optional override from body


# OpenAI-compatible providers share one request shape (just base URL + model differ).
OPENAI_COMPATIBLE = {
    "groq": {
        "url": "https://api.groq.com/openai/v1/chat/completions",
        "model": "llama-3.3-70b-versatile",
    },
    "openai": {
        "url": "https://api.openai.com/v1/chat/completions",
        "model": "gpt-4o-mini",
    },
}


def _cti_context() -> str:
    """Summarise real platform state for the system prompt."""
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT severity, title, category, threat_score, iocs FROM threats "
            "ORDER BY threat_score DESC LIMIT 10"
        ).fetchall()
        logs = conn.execute("SELECT COUNT(*) c FROM logs").fetchone()["c"]

    if not rows:
        return ("The platform currently has no detected threats (no logs ingested yet). "
                f"Total logs processed: {logs}.")

    lines = []
    for r in rows:
        iocs = ", ".join(from_json(r["iocs"], [])[:3])
        lines.append(f"- [{r['severity']}] {r['title']} (category: {r['category']}, "
                     f"score: {r['threat_score']:.0f}, IOCs: {iocs or 'n/a'})")
    return (f"Current platform state — {len(rows)} top threats, {logs} logs processed:\n"
            + "\n".join(lines))


SYSTEM_PROMPT = (
    "You are the CTI Assistant inside ThreatLens, a Cyber Threat Intelligence platform "
    "for Indian organisations. Answer concisely and practically about threats, IOCs "
    "(IPs, domains, file hashes), MITRE ATT&CK techniques, and mitigation steps. "
    "Use the real platform context below when relevant. Format with short markdown "
    "(headings, bullet points, tables) when helpful.\n\n{context}"
)


def _resolve_key(provider: str, header_key: str | None) -> str | None:
    if header_key:
        return header_key
    return {
        "groq": settings.groq_api_key,
        "openai": settings.openai_api_key,
        "gemini": settings.gemini_api_key,
    }.get(provider) or None


async def _call_openai_compatible(provider: str, key: str, messages: list[dict]) -> str | None:
    cfg = OPENAI_COMPATIBLE[provider]
    async with httpx.AsyncClient(timeout=30.0) as client:
        r = await client.post(
            cfg["url"],
            headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json"},
            json={"model": cfg["model"], "messages": messages, "temperature": 0.4},
        )
        if r.status_code != 200:
            return None
        data = r.json()
        return (data.get("choices") or [{}])[0].get("message", {}).get("content")


async def _call_gemini(key: str, system: str, messages: list[dict]) -> str | None:
    # Gemini REST: contents with role user/model; system goes in systemInstruction.
    contents = []
    for m in messages:
        if m["role"] == "system":
            continue
        contents.append({
            "role": "model" if m["role"] == "assistant" else "user",
            "parts": [{"text": m["content"]}],
        })
    url = ("https://generativelanguage.googleapis.com/v1beta/models/"
           f"gemini-1.5-flash:generateContent?key={key}")
    async with httpx.AsyncClient(timeout=30.0) as client:
        r = await client.post(url, json={
            "system_instruction": {"parts": [{"text": system}]},
            "contents": contents,
        })
        if r.status_code != 200:
            return None
        data = r.json()
        cands = data.get("candidates") or []
        if not cands:
            return None
        parts = cands[0].get("content", {}).get("parts", [])
        return "".join(p.get("text", "") for p in parts) or None


@router.post("/chat")
async def chat(
    body: ChatBody,
    x_llm_provider: str | None = Header(default=None),
    x_llm_key: str | None = Header(default=None),
):
    provider = (body.provider or x_llm_provider or settings.llm_provider or "groq").lower()
    key = _resolve_key(provider, x_llm_key)

    # No key anywhere -> tell the frontend to use its scripted mock.
    if not key:
        return {"llm": False, "reply": None,
                "detail": "No LLM key configured — using built-in assistant."}

    system = SYSTEM_PROMPT.format(context=_cti_context())
    msgs = [{"role": m.role, "content": m.content} for m in body.messages]

    try:
        if provider in OPENAI_COMPATIBLE:
            reply = await _call_openai_compatible(
                provider, key, [{"role": "system", "content": system}] + msgs
            )
        elif provider == "gemini":
            reply = await _call_gemini(key, system, msgs)
        else:
            return {"llm": False, "reply": None, "detail": f"Unknown provider '{provider}'."}
    except Exception as e:  # network / provider error -> graceful fallback
        return {"llm": False, "reply": None, "detail": f"LLM call failed: {e}"}

    if not reply:
        return {"llm": False, "reply": None,
                "detail": "LLM returned no content (check key / quota)."}

    return {"llm": True, "provider": provider, "reply": reply}
