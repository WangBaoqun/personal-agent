"""从环境变量加载应用配置。"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv


def _parse_bool(raw: str | None, default: bool) -> bool:
    if raw is None:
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

        return cls(
            llm_base_url=os.getenv("LLM_BASE_URL", cls.llm_base_url),
            llm_api_key=os.getenv("LLM_API_KEY", cls.llm_api_key),
            llm_model=os.getenv("LLM_MODEL", cls.llm_model),
            llm_temperature=float(os.getenv("LLM_TEMPERATURE", str(cls.llm_temperature))),
            runtime_db_path=Path(os.getenv("RUNTIME_DB_PATH", str(cls.runtime_db_path))),
            sandbox_db_path=Path(os.getenv("SANDBOX_DB_PATH", str(cls.sandbox_db_path))),
            worker_lease_ttl_seconds=float(
                os.getenv("WORKER_LEASE_TTL_SECONDS", str(cls.worker_lease_ttl_seconds))
            ),
            worker_heartbeat_interval_seconds=float(
                os.getenv(
                    "WORKER_HEARTBEAT_INTERVAL_SECONDS",
                    str(cls.worker_heartbeat_interval_seconds),
                )
            ),
            worker_poll_interval_seconds=float(
                os.getenv("WORKER_POLL_INTERVAL_SECONDS", str(cls.worker_poll_interval_seconds))
            ),
            scheduler_poll_interval_seconds=float(
                os.getenv(
                    "SCHEDULER_POLL_INTERVAL_SECONDS",
                    str(cls.scheduler_poll_interval_seconds),
                )
            ),
            disable_background_workers=_parse_bool(
                os.getenv("DISABLE_BACKGROUND_WORKERS"),
                cls.disable_background_workers,
            ),
            default_max_steps=int(os.getenv("DEFAULT_MAX_STEPS", str(cls.default_max_steps))),
            default_max_tokens=int(os.getenv("DEFAULT_MAX_TOKENS", str(cls.default_max_tokens))),
            default_max_approvals=int(
                os.getenv("DEFAULT_MAX_APPROVALS", str(cls.default_max_approvals))
            ),
            tool_output_max_chars=int(
                os.getenv("TOOL_OUTPUT_MAX_CHARS", str(cls.tool_output_max_chars))
            ),
            approval_ttl_seconds=float(
                os.getenv("APPROVAL_TTL_SECONDS", str(cls.approval_ttl_seconds))
            ),
            prompt_version=os.getenv("PROMPT_VERSION", cls.prompt_version),
            policy_mode=os.getenv("POLICY_MODE", cls.policy_mode),
            allowed_domains=_parse_csv(os.getenv("ALLOWED_DOMAINS")),
            default_sender=os.getenv("DEFAULT_SENDER", cls.default_sender),
            api_host=os.getenv("API_HOST", cls.api_host),
            api_port=int(os.getenv("API_PORT", str(cls.api_port))),
            api_bearer_token=os.getenv("API_BEARER_TOKEN", cls.api_bearer_token),
            sse_poll_interval_seconds=float(
                os.getenv("SSE_POLL_INTERVAL_SECONDS", str(cls.sse_poll_interval_seconds))
            ),
            sse_heartbeat_interval_seconds=float(
                os.getenv(
                    "SSE_HEARTBEAT_INTERVAL_SECONDS",
                    str(cls.sse_heartbeat_interval_seconds),
                )
            ),
            otel_exporter=os.getenv("OTEL_EXPORTER", cls.otel_exporter).strip().lower(),
            otel_otlp_endpoint=os.getenv("OTEL_OTLP_ENDPOINT", cls.otel_otlp_endpoint),
            otel_service_name=os.getenv("OTEL_SERVICE_NAME", cls.otel_service_name),
        )
