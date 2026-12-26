"""本地 FastAPI 网关：双模鉴权、REST API 与混合模式 SSE 事件流。"""

from personal_agent.api.app import AppRuntime, create_app

__all__ = ["AppRuntime", "create_app"]
