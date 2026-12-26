"""本地一键启动入口：python -m personal_agent。"""

from __future__ import annotations

import argparse
import asyncio
from dataclasses import replace
from pathlib import Path

import uvicorn

from personal_agent.api.app import create_app
from personal_agent.config import Settings
from personal_agent.db.models import ConfigSnapshot
from personal_agent.db.runtime_store import RuntimeStore
from personal_agent.db.sandbox_store import SandboxStore
from personal_agent.db.sqlite import SingleWriterSQLite
from personal_agent.demo import DemoMockLLM, seed_demo_environment


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="python -m personal_agent",
        description="Personal Agent V1.1 本地单体网关、Worker、Scheduler 与 Web 控制台",
    )
    parser.add_argument("--host", default=None, help="监听主机（默认读取 API_HOST 或 127.0.0.1）")
    parser.add_argument("--port", type=int, default=None, help="监听端口（默认读取 API_PORT 或 8000）")
    parser.add_argument(
        "--disable-workers",
        action="store_true",
        help="关闭进程内后台 Worker 与 Scheduler（用于独立 Worker 进程联调或崩溃恢复测试）",
    )
    parser.add_argument(
        "--otel-exporter",
        choices=("console", "otlp", "none"),
        default=None,
        help="覆盖 OTEL_EXPORTER 配置",
    )
    parser.add_argument(
        "--seed-demo",
        action="store_true",
        help="启动前向本地沙箱与调度表注入一套演示数据（监控页变更 + 外部联系人 + 定时任务）",
    )
    parser.add_argument(
        "--demo-mock-llm",
        action="store_true",
        help="使用本地确定性 DemoMockLLM（无需配置 LLM_API_KEY 即可在浏览器体验完整流程）",
    )
    parser.add_argument("--env-file", default=None, help="指定 .env 文件路径")
    return parser.parse_args()


async def _run_demo_seed(settings: Settings) -> None:
    runtime_db = SingleWriterSQLite(settings.runtime_db_path)
    sandbox_db = SingleWriterSQLite(settings.sandbox_db_path)
    try:
        runtime_store = RuntimeStore(runtime_db)
        sandbox_store = SandboxStore(sandbox_db)
        await runtime_store.init_schema()
        await sandbox_store.init_schema()
        snap = ConfigSnapshot(
            base_url=settings.llm_base_url,
            model=settings.llm_model,
            temperature=settings.llm_temperature,
            prompt_version=settings.prompt_version,
            tool_schema_hash="demo-seed",
        )
        info = await seed_demo_environment(runtime_store, sandbox_store, snap)
        print(f"[demo-seed] 已初始化演示数据: {info}")
    finally:
        runtime_db.close()
        sandbox_db.close()


def main() -> None:
    args = _parse_args()
    settings = Settings.from_env(Path(args.env_file) if args.env_file else None)
    overrides: dict[str, object] = {}
    if args.host is not None:
        overrides["api_host"] = args.host
    if args.port is not None:
        overrides["api_port"] = args.port
    if args.disable_workers:
        overrides["disable_background_workers"] = True
    if args.otel_exporter is not None:
        overrides["otel_exporter"] = args.otel_exporter
    if overrides:
        settings = replace(settings, **overrides)  # type: ignore[arg-type]

    if args.seed_demo:
        asyncio.run(_run_demo_seed(settings))

    llm_client = DemoMockLLM() if args.demo_mock_llm else None
    app = create_app(settings=settings, llm_client=llm_client)

    print(
        f"[personal-agent] 启动本地网关: http://{settings.api_host}:{settings.api_port} "
        f"(workers={'off' if settings.disable_background_workers else 'on'}, "
        f"llm={'demo-mock' if args.demo_mock_llm else settings.llm_model}, "
        f"otel={settings.otel_exporter})"
    )
    uvicorn.run(app, host=settings.api_host, port=settings.api_port)


if __name__ == "__main__":
    main()
