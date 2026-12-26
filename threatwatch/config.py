"""Application settings, loaded from environment variables (prefix ``TW_``) and ``.env``."""

from __future__ import annotations

from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict

SEVERITIES = ["info", "low", "medium", "high", "critical"]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="TW_", env_file=".env", extra="ignore")

    # Core
    database_url: str = "sqlite:///./data/threatwatch.db"
    host: str = "127.0.0.1"
    port: int = 8000
    api_key: str | None = None
    # JWT bearer-token authentication (stateless). Clients sign in and receive a signed JWT, then send it as
    # ``Authorization: Bearer <token>`` on every request. Tokens are self-contained and verified by signature
    # and expiry alone - there is no server-side session store, so they cannot be revoked before they expire.
    jwt_secret: str | None = None  # HS256 signing key; auto-generated under data_dir/jwt_secret.key if unset
    jwt_algorithm: str = "HS256"
    jwt_expiry_minutes: int = 720  # how long an issued token stays valid (default 12h)
    # Failed logins allowed per (client IP, username) within 15 minutes before login is blocked.
    login_max_failures: int = 5
    log_level: str = "INFO"
    data_dir: str = "./data"  # runtime data (synced ATT&CK catalogue, ...)

    # Outbound HTTP
    user_agent: str = "Mozilla/5.0 (compatible; ThreatWatch/1.0; +https://github.com/threatwatch)"
    http_timeout: float = 20.0
    http_proxy: str | None = None
    tor_proxy: str | None = None
    onion_sources: str = ""

    # Dark web / leak integrations
    hibp_api_key: str | None = None
    intelx_api_key: str | None = None
    intelx_api_url: str = "https://free.intelx.io"
    github_token: str | None = None

    # Threat intel feeds
    abusech_auth_key: str | None = None
    otx_api_key: str | None = None
    abuseipdb_api_key: str | None = None
    feed_max_items: int = 20000
    ioc_retention_days: int = 90

    # Scheduler
    scheduler_enabled: bool = True
    feeds_interval_minutes: int = 60
    darkweb_interval_hours: int = 24
    phishing_interval_hours: int = 24
    asm_interval_hours: int = 0

    # Alerting
    alert_min_severity: str = "medium"
    alert_webhook_url: str | None = None

    # Anti-phishing
    phishing_max_permutations: int = 1500

    # ASM
    asm_active_default: bool = False
    asm_max_hosts: int = 150
    asm_concurrency: int = 200
    # ASM discovery integrations (optional - passive host discovery via search engines)
    fofa_email: str | None = None  # legacy FOFA accounts; modern API needs only the key
    fofa_api_key: str | None = None  # https://fofa.info/ API key; dork is domain="<root>"
    fofa_size: int = 1000  # max results to request per FOFA query
    google_api_key: str | None = None  # Google Custom Search JSON API key
    google_cse_id: str | None = None  # Programmable Search Engine id (cx); must search the whole web
    google_pages: int = 3  # result pages (x10) to pull for the site: dork per query

    # Autonomous pentest (OWASP Top 10) - drives Claude Code via the Claude Agent SDK.
    # Active, intrusive testing: only ever run against targets you own or are authorised to assess.
    pentest_enabled: bool = False
    pentest_model: str | None = None  # e.g. claude-opus-4-8; None uses the CLI default
    pentest_max_turns: int = 120
    pentest_allowed_tools: list[str] = []  # empty -> module default allowlist
    # False-positive floor for ingesting agent findings: drop anything below this confidence.
    #   tentative -> keep everything   low -> drop only tentative/speculative (default)
    #   medium/high/confirmed -> progressively stricter (fewer findings, fewer false positives)
    pentest_min_confidence: str = "low"
    # Which engine drives the pentest:
    #   "auto"   -> ARTEX when TW_ARTEX_URL is set, otherwise the built-in Claude Agent SDK driver
    #   "artex"  -> always ARTEX (fails fast if not configured)
    #   "claude" -> always the built-in Claude Agent SDK driver
    pentest_engine: str = "auto"

    # ARTEX (https://github.com/BaaRai/ARTEX) - a SEPARATE, self-hosted AGPL-3.0 autonomous
    # pentest service. ThreatWatch only talks to it over its authenticated HTTP API, so no ARTEX
    # code is bundled here and the AGPL network boundary is respected. Run ARTEX yourself and point
    # these at it; its own skills (api-recon, nuclei-scan, bbot-recon, ...) run inside ARTEX.
    artex_url: str | None = None  # e.g. http://127.0.0.1:8787 - credentials in the URL are rejected
    artex_token: str | None = None  # operator Bearer JWT (Authorization: Bearer <token>); never logged
    artex_verify_tls: bool = True  # verify the ARTEX server certificate (only relax for a trusted LAN host)
    artex_task_mode: str = "goal"  # "goal" or "coverage" (ARTEX /api/tasks task_mode)
    artex_coverage_profile: str | None = None  # when task_mode=coverage: web_api | auth_access | recon_surface
    artex_poll_interval: int = 15  # seconds between task-status polls
    artex_timeout: int = 3600  # give up waiting for an ARTEX task after this many seconds

    @property
    def onion_source_list(self) -> list[str]:
        return [s.strip() for s in self.onion_sources.split(",") if s.strip()]

    def integration_status(self) -> dict[str, bool]:
        """Which optional integrations have credentials configured (never exposes values)."""
        return {
            "hibp": bool(self.hibp_api_key),
            "intelx": bool(self.intelx_api_key),
            "github": bool(self.github_token),
            "abusech": bool(self.abusech_auth_key),
            "otx": bool(self.otx_api_key),
            "abuseipdb": bool(self.abuseipdb_api_key),
            "fofa": bool(self.fofa_api_key),
            "google": bool(self.google_api_key and self.google_cse_id),
            "tor": bool(self.tor_proxy),
            "webhook": bool(self.alert_webhook_url),
            "artex": bool(self.artex_url),
        }


@lru_cache
def get_settings() -> Settings:
    return Settings()
