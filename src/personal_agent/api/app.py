"""FastAPI 应用工厂与单体进程生命周期编排（API + Worker + Scheduler + MCP）。"""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, AsyncIterator

from fastapi import FastAPI, Request
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from opentelemetry.sdk.trace.export import SpanExporter
from opentelemetry.trace import SpanKind, Status, StatusCode

from personal_agent.agent.llm_client import LLMClient, OpenAICompatibleLLMClient
from personal_agent.agent.loop import ControlLoop
from personal_agent.api.auth import AuthManager
from personal_agent.api.routes import build_api_router
from personal_agent.api.sse import RunEventBroadcaster
from personal_agent.config import Settings
from personal_agent.db.models import ConfigSnapshot, PolicyMode
from personal_agent.db.runtime_store import RuntimeStore
from personal_agent.db.sandbox_store import SandboxStore
from personal_agent.db.sqlite import SingleWriterSQLite
from personal_agent.mcp_servers.client import MCPManager
from personal_agent.observability import (
    ObservabilityHandle,
    configure_observability,
    extract_trace_context,
    get_tracer,
    sanitize_error_message,
)
from personal_agent.runtime.fault_injection import FaultInjector
from personal_agent.runtime.scheduler import DurableScheduler
from personal_agent.runtime.worker import AgentWorker
from personal_agent.tools.mcp_tools import (
    build_default_mcp_manager,
    make_mcp_policy_provider,
    register_mcp_tools,
)
from personal_agent.tools.registry import ToolRegistry
from personal_agent.tools.runtime_tools import register_runtime_tools


@dataclass(slots=True)
class AppRuntime:
    """FastAPI 应用托管的完整运行时对象图。"""

    settings: Settings
    policy_mode: PolicyMode
    disable_background_workers: bool
    runtime_db: SingleWriterSQLite
    sandbox_db: SingleWriterSQLite
    runtime_store: RuntimeStore
    sandbox_store: SandboxStore
    mcp_manager: MCPManager
    tool_registry: ToolRegistry
    llm_client: LLMClient
    control_loop: ControlLoop
    worker: AgentWorker
    scheduler: DurableScheduler
    broadcaster: RunEventBroadcaster
    auth_manager: AuthManager
    observability: ObservabilityHandle
    owns_llm_client: bool = False
    owns_mcp_manager: bool = True
    background_tasks: list[asyncio.Task[None]] = field(default_factory=list)

    def make_config_snapshot(self) -> ConfigSnapshot:
        return ConfigSnapshot(
            base_url=self.settings.llm_base_url,
            model=self.settings.llm_model,
            temperature=self.settings.llm_temperature,
            prompt_version=self.settings.prompt_version,
            tool_schema_hash=self.tool_registry.schema_hash(),
        )


def _default_web_dir() -> Path:
    return Path(__file__).resolve().parents[3] / "web"


def create_app(
    *,
    settings: Settings | None = None,
    llm_client: LLMClient | None = None,
    mcp_manager: MCPManager | None = None,
    disable_background_workers: bool | None = None,
    policy_mode: PolicyMode | None = None,
    fault_injector: FaultInjector | None = None,
    otel_exporter: SpanExporter | None = None,
    web_dir: Path | None = None,
) -> FastAPI:
    """创建配置好完整生命周期与路由的 FastAPI 应用实例。"""
    cfg = settings or Settings.from_env()
    resolved_disable_bg = (
        cfg.disable_background_workers
        if disable_background_workers is None
        else disable_background_workers
    )
    resolved_policy_mode = policy_mode or PolicyMode(cfg.policy_mode)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        obs_handle = configure_observability(
            exporter_mode=cfg.otel_exporter,
            service_name=cfg.otel_service_name,
            otlp_endpoint=cfg.otel_otlp_endpoint,
            custom_exporter=otel_exporter,
        )
        runtime_db = SingleWriterSQLite(cfg.runtime_db_path)
        sandbox_db = SingleWriterSQLite(cfg.sandbox_db_path)
        runtime_store = RuntimeStore(runtime_db)
        sandbox_store = SandboxStore(sandbox_db)
        await runtime_store.init_schema()
        await sandbox_store.init_schema()

        broadcaster = RunEventBroadcaster()
        runtime_store.add_event_listener(broadcaster.notify)

        owns_mcp = mcp_manager is None
        resolved_mcp = mcp_manager or build_default_mcp_manager(
            cfg.sandbox_db_path,
            allowed_domains=set(cfg.allowed_domains),
            default_sender=cfg.default_sender,
        )
        if owns_mcp:
            await resolved_mcp.start_all()

        owns_llm = llm_client is None
        resolved_llm: LLMClient = llm_client or OpenAICompatibleLLMClient(
            api_key=cfg.llm_api_key,
            default_base_url=cfg.llm_base_url,
            timeout_seconds=cfg.llm_timeout_seconds,
            max_retries=cfg.llm_max_retries,
            retry_base_delay_seconds=cfg.llm_retry_base_delay_seconds,
        )

        # 延迟绑定 scheduler.notify，解决注册工具与构造调度器的顺序依赖。
        scheduler_holder: list[DurableScheduler] = []

        def _notify_scheduler() -> None:
            if scheduler_holder:
                scheduler_holder[0].notify()

        registry = ToolRegistry()
        register_mcp_tools(registry, resolved_mcp, fault_injector=fault_injector)
        register_runtime_tools(
            registry,
            runtime_store,
            on_schedule_changed=_notify_scheduler,
        )

        control_loop = ControlLoop(
            store=runtime_store,
            llm_client=resolved_llm,
            tool_registry=registry,
            policy_mode=resolved_policy_mode,
            policy_data_provider=make_mcp_policy_provider(resolved_mcp),
            allowed_domains=set(cfg.allowed_domains),
            fault_injector=fault_injector,
            lease_ttl_seconds=cfg.worker_lease_ttl_seconds,
            heartbeat_interval_seconds=cfg.worker_heartbeat_interval_seconds,
            tool_output_max_chars=cfg.tool_output_max_chars,
            approval_ttl_seconds=cfg.approval_ttl_seconds,
        )

        worker = AgentWorker(
            store=runtime_store,
            control_loop=control_loop,
            lease_ttl_seconds=cfg.worker_lease_ttl_seconds,
            poll_interval_seconds=cfg.worker_poll_interval_seconds,
        )

        runtime_holder: list[AppRuntime] = []

        scheduler = DurableScheduler(
            store=runtime_store,
            config_provider=lambda: runtime_holder[0].make_config_snapshot(),
            on_run_ready=worker.notify,
            poll_interval_seconds=cfg.scheduler_poll_interval_seconds,
        )
        scheduler_holder.append(scheduler)

        runtime = AppRuntime(
            settings=cfg,
            policy_mode=resolved_policy_mode,
            disable_background_workers=resolved_disable_bg,
            runtime_db=runtime_db,
            sandbox_db=sandbox_db,
            runtime_store=runtime_store,
            sandbox_store=sandbox_store,
            mcp_manager=resolved_mcp,
            tool_registry=registry,
            llm_client=resolved_llm,
            control_loop=control_loop,
            worker=worker,
            scheduler=scheduler,
            broadcaster=broadcaster,
            auth_manager=AuthManager(cfg.api_bearer_token),
            observability=obs_handle,
            owns_llm_client=owns_llm,
            owns_mcp_manager=owns_mcp,
        )
        runtime_holder.append(runtime)
        app.state.runtime = runtime

        if not resolved_disable_bg:
            runtime.background_tasks.append(
                asyncio.create_task(worker.run_forever(), name="personal-agent-worker")
            )
            runtime.background_tasks.append(
                asyncio.create_task(scheduler.run_forever(), name="personal-agent-scheduler")
            )

        try:
            yield
        finally:
            worker.stop()
            scheduler.stop()
            broadcaster.notify_all()
            for task in runtime.background_tasks:
                task.cancel()
            if runtime.background_tasks:
                await asyncio.gather(*runtime.background_tasks, return_exceptions=True)
            runtime.background_tasks.clear()

            runtime_store.remove_event_listener(broadcaster.notify)
            if owns_mcp:
                await resolved_mcp.close_all()
            if owns_llm and hasattr(resolved_llm, "close"):
                await resolved_llm.close()
            runtime_db.close()
            sandbox_db.close()
            obs_handle.shutdown()
            app.state.runtime = None

    app = FastAPI(
        title="Personal Agent V1.1 Gateway",
        version="1.1.0",
        lifespan=lifespan,
    )

    @app.middleware("http")
    async def otel_http_middleware(request: Request, call_next: Any) -> Any:
        tracer = get_tracer("personal_agent.api")
        incoming_carrier = {
            k.lower(): v
            for k, v in request.headers.items()
            if k.lower() in {"traceparent", "tracestate"}
        }
        parent_ctx = extract_trace_context(incoming_carrier)
        with tracer.start_as_current_span(
            f"HTTP {request.method} {request.url.path}",
            context=parent_ctx,
            kind=SpanKind.SERVER,
            attributes={
                "http.method": request.method,
                "http.route": request.url.path,
            },
        ) as span:
            try:
                response = await call_next(request)
                span.set_attribute("http.status_code", int(response.status_code))
                if response.status_code >= 500:
                    span.set_status(Status(StatusCode.ERROR, f"HTTP {response.status_code}"))
                return response
            except Exception as exc:
                span.set_status(Status(StatusCode.ERROR, sanitize_error_message(f"{type(exc).__name__}: {exc}")))
                raise

    app.include_router(build_api_router())

    resolved_web_dir = (web_dir or _default_web_dir()).resolve()
    index_html = resolved_web_dir / "index.html"
    if resolved_web_dir.is_dir() and index_html.is_file():
        app.mount("/static", StaticFiles(directory=str(resolved_web_dir)), name="web-static")

        def _serve_index() -> FileResponse:
            return FileResponse(
                str(index_html),
                headers={"Cache-Control": "no-cache"},
            )

        app.add_api_route("/", _serve_index, methods=["GET"], include_in_schema=False)
        app.add_api_route("/approvals", _serve_index, methods=["GET"], include_in_schema=False)

    return app
