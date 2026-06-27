"""Application settings. Optional API keys upgrade enrichment from keyless
sources to premium ones automatically when present in the environment / .env."""
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    # SQLite database file (created on first run)
    database_path: str = "cti.db"

    # CORS: the Vite dev server + common preview ports. "*" is fine for a demo.
    cors_origins: str = "*"

    # ---- Optional premium API keys (keyless sources used when these are blank) ----
    vt_api_key: str = ""          # VirusTotal  -> https://www.virustotal.com/gui/my-apikey
    abuseipdb_key: str = ""       # AbuseIPDB   -> https://www.abuseipdb.com/account/api
    abusech_auth_key: str = ""    # abuse.ch (ThreatFox/URLhaus) -> https://auth.abuse.ch

    # ---- Optional LLM keys for the AI Assistant (in-app panel can override) ----
    llm_provider: str = "groq"    # default provider when only a bare key is set
    groq_api_key: str = ""        # https://console.groq.com/keys  (free, fast)
    openai_api_key: str = ""      # https://platform.openai.com/api-keys
    gemini_api_key: str = ""      # https://aistudio.google.com/app/apikey

    # Network timeouts (seconds) for outbound intel lookups
    http_timeout: float = 8.0


settings = Settings()
