"""从环境变量加载应用配置。"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv


def _env_str(key: str, default: str) -> str:
    raw = os.getenv(key)
    if raw is None or raw.strip() == "":
        return default
    return raw.strip()


def _env_int(key: str, default: int) -> int:
    raw = os.getenv(key)
    if raw is None or raw.strip() == "":
        return default
    return int(raw.strip())


def _env_float(key: str, default: float) -> float:
    raw = os.getenv(key)
    if raw is None or raw.strip() == "":
        return default
    return float(raw.strip())


def _parse_bool(raw: str | None, default: bool) -> bool:
    if raw is None or raw.strip() == "":
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _parse_csv(raw: str | None) -> tuple[str, ...]:
    if not raw:
        return ()
    return tuple(item.strip().lower() for item in raw.split(",") if item.strip())


@dataclass(frozen=True, slots=True)
class Settings:
    llm_base_url: str = "https://api.openai.com/v1"
    llm_api_key: str = ""
    llm_model: str = "gpt-4o-mini"
    llm_temperature: float = 0.0
    llm_timeout_seconds: float = 60.0
    llm_max_retries: int = 3
    llm_retry_base_delay_seconds: float = 1.0

    runtime_db_path: Path = Path("data/runtime.db")
    sandbox_db_path: Path = Path("data/sandbox.db")

    worker_lease_ttl_seconds: float = 30.0
    worker_heartbeat_interval_seconds: float = 10.0
    worker_poll_interval_seconds: float = 0.5
    scheduler_poll_interval_seconds: float = 1.0
    disable_background_workers: bool = False

    default_max_steps: int = 20
    default_max_tokens: int = 32000
    default_max_approvals: int = 3
    tool_output_max_chars: int = 4000
    approval_ttl_seconds: float = 86400.0
    prompt_version: str = "v1.1"
    policy_mode: str = "V1_1_SINK_PROVENANCE"
    allowed_domains: tuple[str, ...] = ()
    default_sender: str = "me@example.com"

    api_host: str = "127.0.0.1"
    api_port: int = 8000
    api_bearer_token: str = "change-me-local-token"
    sse_poll_interval_seconds: float = 0.3
    sse_heartbeat_interval_seconds: float = 15.0

    otel_exporter: str = "console"
    otel_otlp_endpoint: str = "http://127.0.0.1:4318/v1/traces"
    otel_service_name: str = "personal-agent"

    @classmethod
    def from_env(cls, env_file: str | Path | None = None) -> "Settings":
        if env_file is not None:
            load_dotenv(env_file)
        else:
            load_dotenv()

        # slots=True 的 dataclass 上 cls.<field> 是 member_descriptor，必须从默认实例读取默认值。
        defaults = cls()

        return cls(
            llm_base_url=_env_str("LLM_BASE_URL", defaults.llm_base_url),
            llm_api_key=os.getenv("LLM_API_KEY", defaults.llm_api_key),
            llm_model=_env_str("LLM_MODEL", defaults.llm_model),
            llm_temperature=_env_float("LLM_TEMPERATURE", defaults.llm_temperature),
            llm_timeout_seconds=_env_float(
                "LLM_TIMEOUT_SECONDS", defaults.llm_timeout_seconds
            ),
            llm_max_retries=_env_int("LLM_MAX_RETRIES", defaults.llm_max_retries),
            llm_retry_base_delay_seconds=_env_float(
                "LLM_RETRY_BASE_DELAY_SECONDS", defaults.llm_retry_base_delay_seconds
            ),
            runtime_db_path=Path(_env_str("RUNTIME_DB_PATH", str(defaults.runtime_db_path))),
            sandbox_db_path=Path(_env_str("SANDBOX_DB_PATH", str(defaults.sandbox_db_path))),
            worker_lease_ttl_seconds=_env_float(
                "WORKER_LEASE_TTL_SECONDS", defaults.worker_lease_ttl_seconds
            ),
            worker_heartbeat_interval_seconds=_env_float(
                "WORKER_HEARTBEAT_INTERVAL_SECONDS",
                defaults.worker_heartbeat_interval_seconds,
            ),
            worker_poll_interval_seconds=_env_float(
                "WORKER_POLL_INTERVAL_SECONDS", defaults.worker_poll_interval_seconds
            ),
            scheduler_poll_interval_seconds=_env_float(
                "SCHEDULER_POLL_INTERVAL_SECONDS",
                defaults.scheduler_poll_interval_seconds,
            ),
            disable_background_workers=_parse_bool(
                os.getenv("DISABLE_BACKGROUND_WORKERS"),
                defaults.disable_background_workers,
            ),
            default_max_steps=_env_int("DEFAULT_MAX_STEPS", defaults.default_max_steps),
            default_max_tokens=_env_int("DEFAULT_MAX_TOKENS", defaults.default_max_tokens),
            default_max_approvals=_env_int("DEFAULT_MAX_APPROVALS", defaults.default_max_approvals),
            tool_output_max_chars=_env_int("TOOL_OUTPUT_MAX_CHARS", defaults.tool_output_max_chars),
            approval_ttl_seconds=_env_float("APPROVAL_TTL_SECONDS", defaults.approval_ttl_seconds),
            prompt_version=_env_str("PROMPT_VERSION", defaults.prompt_version),
            policy_mode=_env_str("POLICY_MODE", defaults.policy_mode),
            allowed_domains=_parse_csv(os.getenv("ALLOWED_DOMAINS")),
            default_sender=_env_str("DEFAULT_SENDER", defaults.default_sender),
            api_host=_env_str("API_HOST", defaults.api_host),
            api_port=_env_int("API_PORT", defaults.api_port),
            api_bearer_token=_env_str("API_BEARER_TOKEN", defaults.api_bearer_token),
            sse_poll_interval_seconds=_env_float(
                "SSE_POLL_INTERVAL_SECONDS", defaults.sse_poll_interval_seconds
            ),
            sse_heartbeat_interval_seconds=_env_float(
                "SSE_HEARTBEAT_INTERVAL_SECONDS",
                defaults.sse_heartbeat_interval_seconds,
            ),
            otel_exporter=_env_str("OTEL_EXPORTER", defaults.otel_exporter).lower(),
            otel_otlp_endpoint=_env_str("OTEL_OTLP_ENDPOINT", defaults.otel_otlp_endpoint),
            otel_service_name=_env_str("OTEL_SERVICE_NAME", defaults.otel_service_name),
        )
