"""Typed settings. Invalid configuration stops startup without echoing values."""

import re
import sys
from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, ValidationError, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

ROOT = Path(__file__).resolve().parents[2]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="KAV_", env_file=ROOT / ".env", extra="ignore")

    # Hosted environments hold synthetic data only and can never scan. Unknown values are rejected.
    environment: Literal["local", "free-demo", "aws-demo"] = "local"
    release: str = Field("development", max_length=60)
    database_url: str = f"sqlite:///{(ROOT / 'var' / 'kavachsetu.db').as_posix()}"
    session_hours: int = Field(8, ge=1, le=24)
    reauth_minutes: int = Field(5, ge=1, le=30)
    cookie_secure: bool = False
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"
    login_max_failures: int = Field(5, ge=3, le=20)
    login_window_seconds: int = Field(300, ge=30)

    # Server-enforced ceilings. A scope may be stricter, never looser.
    hard_max_requests_per_job: int = Field(500, ge=1, le=2000)
    hard_min_delay_ms: int = Field(20, ge=0)
    max_response_bytes: int = Field(5_000_000, ge=1024)
    request_timeout_seconds: float = Field(10, gt=0, le=60)
    latency_stop_seconds: float = Field(5, gt=0)
    max_evidence_chars: int = Field(8000, ge=256)
    absent_scans_before_retired: int = Field(3, ge=2)
    max_pause_seconds: int = Field(1800, ge=1)
    # "address:port" of an approved resolver. Empty disables DNS observations.
    dns_server: str = Field("", pattern=r"^(|[\d.]+:\d{1,5})$")
    evidence_retention_days: int = Field(180, ge=1)
    evidence_storage: Literal["database", "local_file"] = "database"
    evidence_dir: str = ""
    # Stays False unless an operator explicitly enables P3-J-gated external assessment locally.
    authorised_assessment_enabled: bool = False

    # Deployment privacy boundary: LAB_DEMO permits sanitised Cloudflare Qwen; BANK_PRIVATE forbids external AI APIs.
    deployment_mode: Literal["LAB_DEMO", "BANK_PRIVATE"] = "LAB_DEMO"
    # Local inference only: a loopback address is enforced here, not just documented.
    model_provider: Literal["none", "ollama", "llamacpp", "hf_space", "cloudflare_ai"] = "none"
    model_name: str = "qwen2.5:1.5b"
    model_base_url: str = Field("http://127.0.0.1:11434", pattern=r"^http://(127\.0\.0\.1|localhost|ollama):\d+$")
    model_timeout_seconds: float = Field(60, gt=0, le=300)
    # Optional remote endpoints (SYNTHETIC data only; HTTPS allowlist + Bearer token required).
    remote_model_url: str = Field(
        "",
        pattern=r"^(|https://[a-z0-9][a-z0-9-]*\.hf\.space|https://api\.cloudflare\.com/client/v4/accounts/[a-fA-F0-9]{32}/ai/v1)$",
    )
    remote_model_token: str = ""
    remote_model_name: str = Field("Qwen/Qwen2.5-1.5B-Instruct", max_length=120)
    embedding_provider: Literal["none", "ollama"] = "none"
    embedding_model: str = "nomic-embed-text"

    @property
    def hosted(self) -> bool:
        return self.environment != "local"

    @model_validator(mode="after")
    def _hosted_is_safe(self) -> "Settings":
        """A hosted copy refuses to start with a setting that is only acceptable on one machine."""
        if self.deployment_mode == "BANK_PRIVATE" and self.model_provider in ("cloudflare_ai", "hf_space"):
            raise ValueError(
                "BANK_PRIVATE mode forbids external model providers (cloudflare_ai, hf_space); "
                "use ollama, llamacpp, or none"
            )
        if self.model_provider == "hf_space":
            if (
                not re.fullmatch(r"https://[a-z0-9][a-z0-9-]*\.hf\.space", self.remote_model_url)
                or len(self.remote_model_token) < 16
            ):
                raise ValueError(
                    "hf_space requires KAV_REMOTE_MODEL_URL (https://*.hf.space) and KAV_REMOTE_MODEL_TOKEN (16+ chars)"
                )
        if self.model_provider == "cloudflare_ai":
            if (
                not re.fullmatch(
                    r"https://api\.cloudflare\.com/client/v4/accounts/[a-fA-F0-9]{32}/ai/v1",
                    self.remote_model_url,
                )
                or len(self.remote_model_token) < 16
            ):
                raise ValueError(
                    "cloudflare_ai requires KAV_REMOTE_MODEL_URL "
                    "(https://api.cloudflare.com/client/v4/accounts/<32-hex-id>/ai/v1) "
                    "and KAV_REMOTE_MODEL_TOKEN (16+ chars)"
                )
            if not self.remote_model_name.startswith("@cf/"):
                raise ValueError(
                    "cloudflare_ai requires KAV_REMOTE_MODEL_NAME starting with @cf/ (e.g. @cf/qwen/qwen3.8-27b)"
                )
        if self.hosted:
            if not self.cookie_secure:
                raise ValueError("KAV_COOKIE_SECURE must be true in a hosted environment")
            if "database_url" not in self.model_fields_set:
                raise ValueError("KAV_DATABASE_URL must be set in a hosted environment")
            if self.model_provider in ("ollama", "llamacpp") or self.embedding_provider != "none" or self.dns_server:
                raise ValueError("The model and DNS settings are for local use only")
            if self.evidence_storage != "database":
                raise ValueError("Hosted copies store evidence in the database")
            if self.authorised_assessment_enabled:
                raise ValueError("Authorised external assessment is disabled in hosted environments")
        return self

    def resolved_evidence_dir(self) -> Path:
        return Path(self.evidence_dir) if self.evidence_dir else ROOT / "var" / "evidence"

    def resolved_database_url(self) -> str:
        prefix = "sqlite:///./"
        if self.database_url.startswith(prefix):
            return f"sqlite:///{(ROOT / self.database_url[len(prefix) :]).as_posix()}"
        return self.database_url


@lru_cache
def get_settings() -> Settings:
    try:
        return Settings()
    except ValidationError as exc:
        fields = ", ".join(
            ("KAV_" + str(e["loc"][0]).upper() + " " if e["loc"] else "") + f"({e['msg']})" for e in exc.errors()
        )
        sys.exit(f"Invalid configuration: {fields}")
