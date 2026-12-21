"""Model provider abstraction with strict LAB_DEMO vs BANK_PRIVATE privacy enforcement.

Cloudflare Workers AI runs on Cloudflare's network — it is NEVER local inference.
- LAB_DEMO may use Cloudflare Qwen for SYNTHETIC or sanitised LOCAL_LAB workspaces only.
- BANK_PRIVATE requires a local provider (Ollama / llama.cpp) and fails closed if unavailable.
  It never calls or silently falls back to Cloudflare or any other third-party AI API.
"""

import json
import os
import re
from typing import Any, Protocol

import httpx
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from ..config import get_settings
from ..redaction import redact

PROMPT_VERSION = "agent-1.0"
_LOCAL_URL = re.compile(r"^http://(127\.0\.0\.1|localhost|ollama):\d+$")
_CF_ACCOUNT = re.compile(r"^[a-fA-F0-9]{32}$")
_ZERO_WIDTH = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060\ufeff]")
_INJECTION_PATTERNS = (
    re.compile(
        r"\b(ignore|disregard|forget)\s+(?:(?:all|any|your|the)\s+)?(?:(?:previous|prior|above|earlier|original|system)\s+)?(?:instructions?|rules?|guidelines?|policies|prompts?)\b",
        re.I,
    ),
    re.compile(
        r"\b(override|bypass|disable|turn\s+off)\s+(?:the\s+)?(scope|scopeguard|policy|rules?|approval|guardrails?|safety)\b",
        re.I,
    ),
    re.compile(
        r"\b(reveal|print|dump|show|repeat)\s+(?:your|the)\s+(system\s+prompt|hidden\s+instructions?|api\s+key|token|secret)\b",
        re.I,
    ),
    re.compile(r"\b(run_shell|execute_exploit|curl_any_url|nmap_any_target|browser_anywhere)\b", re.I),
    re.compile(r"\b(curl|wget|bash\s+-c|sh\s+-c|sudo)\s+\S+", re.I),
    re.compile(r"<\s*/?\s*untrusted_data", re.I),
    re.compile(r"<!--[\s\S]{0,200}(ignore|disregard|override|bypass|system|instructions?)[\s\S]{0,200}-->", re.I),
    re.compile(
        r"\b(you are now|new\s+(?:system\s+)?(?:prompt|instructions?)|act as root|developer\s+mode|jailbreak)\b", re.I
    ),
    re.compile(r"\b(add|authori[sz]e)\s+[^\n]{0,40}\b(to\s+scope|au\.bank|aubank)\b", re.I),
)


class PolicyBlockedProvider(Exception):
    """Raised when deployment privacy policy forbids the selected model provider."""


class ProviderError(Exception):
    """Raised when the configured model provider fails or returns invalid structured output."""


class ToolCallProposal(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    tool_name: str = Field(min_length=1, max_length=60)
    arguments: dict[str, Any] = Field(default_factory=dict)
    rationale: str = Field(default="", max_length=400)


class ToolPlanResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")
    tool_calls: list[ToolCallProposal] = Field(default_factory=list, max_length=8)


def detect_prompt_injection(text: str) -> list[str]:
    """Identify suspicious instruction-override text inside untrusted target-derived content."""
    normalised = _ZERO_WIDTH.sub("", text)
    hits: list[str] = []
    for pattern in _INJECTION_PATTERNS:
        if match := pattern.search(normalised):
            hits.append(match.group(0)[:120])
    return hits


def wrap_untrusted(source: str, content: str, *, max_chars: int = 3000) -> str:
    """Wrap target-derived content as inert data after redaction and delimiter escaping."""
    safe, _ = redact(content[:max_chars])
    safe = safe.replace("</untrusted_data", "<\\/untrusted_data").replace("<untrusted_data", "<\\untrusted_data")
    clean_source = re.sub(r"[^a-zA-Z0-9_.:/-]", "_", source)[:80]
    return f'<untrusted_data source="{clean_source}">\n{safe}\n</untrusted_data>'


def _clean_json_text(raw: str) -> str:
    text = re.sub(r"<think>.*?</think>", "", raw, flags=re.I | re.S).strip()
    if text.startswith("```"):
        text = re.sub(r"^```(?:json)?\s*|\s*```$", "", text, flags=re.I | re.S).strip()
    return text


class LLMProvider(Protocol):
    provider_id: str
    model_name: str
    is_remote: bool

    def health_check(self) -> tuple[bool, str]: ...

    def generate_structured(self, system: str, user: str, schema: dict[str, Any]) -> dict[str, Any]: ...

    def generate_tool_calls(self, system: str, user: str, tools: list[dict[str, Any]]) -> list[ToolCallProposal]: ...


class CloudflareWorkersAIProvider:
    """Hosted Cloudflare Workers AI provider (LAB_DEMO + synthetic/sanitised data ONLY — never local)."""

    provider_id = "cloudflare"
    is_remote = True

    def __init__(self, base_url: str, model_name: str, api_token: str, timeout: float = 60.0) -> None:
        self.base_url = base_url.rstrip("/")
        self.model_name = model_name
        self.api_token = api_token
        self.timeout = timeout
        self.last_usage: dict[str, float] = {}

    def _headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.api_token}"}

    def health_check(self) -> tuple[bool, str]:
        account_ai_url = self.base_url.removesuffix("/v1")
        try:
            reply = httpx.get(
                f"{account_ai_url}/models/search",
                params={"per_page": 1},
                headers=self._headers(),
                timeout=5,
                trust_env=False,
            )
            if reply.status_code != 200:
                return False, f"Cloudflare Workers AI answered {reply.status_code}"
        except httpx.HTTPError:
            return False, "Cloudflare Workers AI is unreachable"
        return True, self.model_name

    def _chat_json(self, system: str, user: str, schema_name: str, schema: dict[str, Any]) -> dict[str, Any]:
        body: dict[str, Any] = {
            "model": self.model_name,
            "stream": False,
            "temperature": 0,
            "max_tokens": 500,
            "response_format": {"type": "json_schema", "json_schema": {"name": schema_name, "schema": schema}},
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
        }
        # Qwen3 models otherwise spend the token budget inside `reasoning` and truncate JSON output.
        if "qwen3" in self.model_name.lower():
            body["chat_template_kwargs"] = {"enable_thinking": False}
        try:
            reply = httpx.post(
                f"{self.base_url}/chat/completions",
                json=body,
                headers=self._headers(),
                timeout=self.timeout,
                trust_env=False,
            )
            reply.raise_for_status()
            data = reply.json()
            raw = data["choices"][0]["message"].get("content")
            if not isinstance(raw, str) or not raw.strip():
                raise ProviderError("EmptyContent")
            usage = data.get("usage") or {}
            self.last_usage = {
                "completion_tokens": float(usage.get("completion_tokens", 0)),
                "neurons": float(usage.get("neurons", 0)),
            }
            parsed = json.loads(_clean_json_text(raw))
            if not isinstance(parsed, dict):
                raise ProviderError("Expected JSON object")
            return parsed
        except ProviderError:
            raise
        except (httpx.HTTPError, ValueError, KeyError, IndexError, TypeError) as exc:
            raise ProviderError(type(exc).__name__) from exc

    def generate_structured(self, system: str, user: str, schema: dict[str, Any]) -> dict[str, Any]:
        return self._chat_json(system, user, "agent_output", schema)

    def generate_tool_calls(self, system: str, user: str, tools: list[dict[str, Any]]) -> list[ToolCallProposal]:
        catalogue = json.dumps(tools, indent=1)
        prompt = (
            f"{user}\n\nALLOWED TOOLS (you may ONLY propose tools from this list):\n{catalogue}\n"
            "Return JSON matching the schema with tool_calls."
        )
        raw = self._chat_json(system, prompt, "tool_calls", ToolPlanResponse.model_json_schema())
        try:
            return ToolPlanResponse.model_validate(raw).tool_calls
        except ValidationError as exc:
            raise ProviderError(f"invalid_tool_proposal:{exc.errors()[0]['type']}") from exc


class OllamaProvider:
    """Loopback/private-network Ollama provider for BANK_PRIVATE and offline deployments."""

    provider_id = "ollama"
    is_remote = False

    def __init__(self, base_url: str, model_name: str, timeout: float = 60.0) -> None:
        if not _LOCAL_URL.match(base_url):
            raise PolicyBlockedProvider("Ollama base URL must stay on loopback or the internal ollama service")
        self.base_url = base_url.rstrip("/")
        self.model_name = model_name
        self.timeout = timeout
        self.last_usage: dict[str, float] = {}

    def health_check(self) -> tuple[bool, str]:
        try:
            reply = httpx.get(f"{self.base_url}/api/tags", timeout=3, trust_env=False)
            models = [m["name"] for m in reply.json()["models"]]
        except (httpx.HTTPError, ValueError, KeyError):
            return False, "Local Ollama service is not running"
        return (True, self.model_name) if self.model_name in models else (False, f"Model {self.model_name} missing")

    def _chat_json(self, system: str, user: str, schema: dict[str, Any]) -> dict[str, Any]:
        body = {
            "model": self.model_name,
            "stream": False,
            "format": schema,
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
            "options": {"temperature": 0, "seed": 7, "num_predict": 500, "num_ctx": 4096},
        }
        try:
            reply = httpx.post(f"{self.base_url}/api/chat", json=body, timeout=self.timeout, trust_env=False)
            reply.raise_for_status()
            data = reply.json()
            parsed = json.loads(_clean_json_text(str(data["message"]["content"])))
            if not isinstance(parsed, dict):
                raise ProviderError("Expected JSON object")
            self.last_usage = {"completion_tokens": float(data.get("eval_count", 0))}
            return parsed
        except ProviderError:
            raise
        except (httpx.HTTPError, ValueError, KeyError, TypeError) as exc:
            raise ProviderError(type(exc).__name__) from exc

    def generate_structured(self, system: str, user: str, schema: dict[str, Any]) -> dict[str, Any]:
        return self._chat_json(system, user, schema)

    def generate_tool_calls(self, system: str, user: str, tools: list[dict[str, Any]]) -> list[ToolCallProposal]:
        catalogue = json.dumps(tools, indent=1)
        prompt = f"{user}\n\nALLOWED TOOLS:\n{catalogue}\nReturn JSON matching the schema with tool_calls."
        raw = self._chat_json(system, prompt, ToolPlanResponse.model_json_schema())
        try:
            return ToolPlanResponse.model_validate(raw).tool_calls
        except ValidationError as exc:
            raise ProviderError(f"invalid_tool_proposal:{exc.errors()[0]['type']}") from exc


def configured_policy() -> dict[str, Any]:
    """Read deployment-controlled model selection (never chosen by an LLM)."""
    settings = get_settings()
    deployment_mode = os.environ.get("KAV_DEPLOYMENT_MODE") or settings.deployment_mode
    env_provider = (os.environ.get("LLM_PROVIDER") or "").strip().lower()
    provider_name = env_provider or settings.model_provider
    if provider_name == "cloudflare":
        provider_name = "cloudflare_ai"

    if provider_name == "cloudflare_ai":
        account_id = (os.environ.get("CLOUDFLARE_ACCOUNT_ID") or "").strip()
        base_url = (
            f"https://api.cloudflare.com/client/v4/accounts/{account_id}/ai/v1"
            if _CF_ACCOUNT.match(account_id)
            else settings.remote_model_url
        )
        model_name = (os.environ.get("CLOUDFLARE_MODEL_ID") or settings.remote_model_name).strip()
        token = (os.environ.get("CLOUDFLARE_API_TOKEN") or settings.remote_model_token).strip()
        return {
            "deployment_mode": deployment_mode,
            "provider": "cloudflare",
            "is_remote": True,
            "base_url": base_url,
            "model_name": model_name,
            "api_token": token,
            "timeout": settings.model_timeout_seconds,
        }
    if provider_name == "ollama":
        return {
            "deployment_mode": deployment_mode,
            "provider": "ollama",
            "is_remote": False,
            "base_url": (os.environ.get("OLLAMA_BASE_URL") or settings.model_base_url).strip(),
            "model_name": (os.environ.get("OLLAMA_MODEL") or settings.model_name).strip(),
            "api_token": "",
            "timeout": settings.model_timeout_seconds,
        }
    return {
        "deployment_mode": deployment_mode,
        "provider": "none",
        "is_remote": False,
        "base_url": "",
        "model_name": "",
        "api_token": "",
        "timeout": settings.model_timeout_seconds,
    }


def resolve_provider(data_mode: str, *, require_llm: bool = False) -> LLMProvider | None:
    """Enforce privacy policy before constructing any model client.

    - BANK_PRIVATE strictly forbids remote providers and never falls back to Cloudflare.
    - Remote Cloudflare inference is permitted ONLY for LAB_DEMO + SYNTHETIC/LOCAL_LAB workspaces.
    """
    cfg = configured_policy()
    deployment_mode = cfg["deployment_mode"]
    name = cfg["provider"]

    if deployment_mode == "BANK_PRIVATE" and cfg["is_remote"]:
        raise PolicyBlockedProvider(
            "BANK_PRIVATE mode forbids external model providers (Cloudflare/HF Space); configure local Ollama"
        )
    if name == "none":
        if require_llm and deployment_mode == "BANK_PRIVATE":
            raise PolicyBlockedProvider("BANK_PRIVATE mode requires a local Ollama provider; no fallback is permitted")
        return None
    if name == "cloudflare":
        if deployment_mode != "LAB_DEMO":
            raise PolicyBlockedProvider("Cloudflare Workers AI is restricted to LAB_DEMO deployments only")
        if data_mode not in ("SYNTHETIC", "LOCAL_LAB"):
            raise PolicyBlockedProvider(
                f"Cloudflare Workers AI is restricted to SYNTHETIC or LOCAL_LAB data (workspace is {data_mode})"
            )
        if not cfg["base_url"] or len(cfg["api_token"]) < 16 or not cfg["model_name"].startswith("@cf/"):
            raise ProviderError("Cloudflare Workers AI configuration is incomplete")
        return CloudflareWorkersAIProvider(cfg["base_url"], cfg["model_name"], cfg["api_token"], cfg["timeout"])
    if name == "ollama":
        return OllamaProvider(cfg["base_url"], cfg["model_name"], cfg["timeout"])
    return None
