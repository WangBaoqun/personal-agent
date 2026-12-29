"""OpenAI 兼容 LLM 客户端抽象（基于 AsyncOpenAI，含单次超时与指数退避重试）。"""

from __future__ import annotations

import asyncio
import json
from collections.abc import Awaitable, Callable
from typing import Any, Protocol

import httpx

from personal_agent.db.models import ConfigSnapshot, LLMResponse, ToolCallSpec


class LLMClient(Protocol):
    async def chat_complete(
        self,
        *,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
        config: ConfigSnapshot,
    ) -> LLMResponse: ...


def _is_transient_llm_error(exc: BaseException) -> bool:
    """判定是否为可重试的瞬态错误（429 限流、5xx 服务端异常、网络/连接超时）。"""
    if isinstance(
        exc,
        (
            asyncio.TimeoutError,
            TimeoutError,
            httpx.TimeoutException,
            httpx.ConnectError,
            httpx.RemoteProtocolError,
            httpx.NetworkError,
        ),
    ):
        return True

    status_code = getattr(exc, "status_code", None)
    if isinstance(status_code, int) and (status_code == 429 or status_code >= 500):
        return True

    try:
        from openai import (
            APIConnectionError,
            APITimeoutError,
            InternalServerError,
            RateLimitError,
        )

        if isinstance(
            exc,
            (APITimeoutError, APIConnectionError, RateLimitError, InternalServerError),
        ):
            return True
    except Exception:
        pass

    return False


class OpenAICompatibleLLMClient:
    """基于官方 openai.AsyncOpenAI 的轻量封装，支持超时、指数退避重试与任意兼容 base_url。"""

    def __init__(
        self,
        *,
        api_key: str,
        default_base_url: str | None = None,
        timeout_seconds: float = 60.0,
        max_retries: int = 3,
        retry_base_delay_seconds: float = 1.0,
        sleep_fn: Callable[[float], Awaitable[None]] | None = None,
    ) -> None:
        self._api_key = api_key
        self._default_base_url = default_base_url
        self._timeout_seconds = max(0.01, float(timeout_seconds))
        self._max_retries = max(0, int(max_retries))
        self._retry_base_delay_seconds = max(0.0, float(retry_base_delay_seconds))
        self._sleep = sleep_fn or asyncio.sleep
        self._clients: dict[str, Any] = {}

    def _get_client(self, base_url: str) -> Any:
        url = base_url or self._default_base_url or "https://api.openai.com/v1"
        client = self._clients.get(url)
        if client is None:
            from openai import AsyncOpenAI

            # 禁用 SDK 内部隐藏重试，统一由本客户端执行确定性超时与指数退避重试。
            client = AsyncOpenAI(
                api_key=self._api_key,
                base_url=url,
                timeout=self._timeout_seconds,
                max_retries=0,
            )
            self._clients[url] = client
        return client

    async def chat_complete(
        self,
        *,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
        config: ConfigSnapshot,
    ) -> LLMResponse:
        client = self._get_client(config.base_url)
        kwargs: dict[str, Any] = {
            "model": config.model,
            "messages": messages,
            "temperature": config.temperature,
        }
        if tools:
            kwargs["tools"] = tools

        completion: Any = None
        for attempt in range(self._max_retries + 1):
            try:
                completion = await asyncio.wait_for(
                    client.chat.completions.create(**kwargs),
                    timeout=self._timeout_seconds,
                )
                break
            except Exception as exc:
                if attempt >= self._max_retries or not _is_transient_llm_error(exc):
                    raise
                delay = self._retry_base_delay_seconds * (2**attempt)
                await self._sleep(delay)

        choice = completion.choices[0]
        msg = choice.message

        parsed_calls: list[ToolCallSpec] = []
        if msg.tool_calls:
            for tc in msg.tool_calls:
                raw_args = tc.function.arguments or "{}"
                try:
                    args_dict = json.loads(raw_args)
                    if not isinstance(args_dict, dict):
                        args_dict = {"_raw": args_dict}
                except json.JSONDecodeError:
                    args_dict = {"_raw_invalid_json": raw_args}
                parsed_calls.append(
                    ToolCallSpec(
                        id=tc.id,
                        name=tc.function.name,
                        arguments=args_dict,
                    )
                )

        usage = completion.usage
        prompt_tokens = int(getattr(usage, "prompt_tokens", 0) or 0)
        completion_tokens = int(getattr(usage, "completion_tokens", 0) or 0)
        total_tokens = int(getattr(usage, "total_tokens", prompt_tokens + completion_tokens) or 0)

        return LLMResponse(
            content=msg.content,
            tool_calls=parsed_calls,
            prompt_tokens=prompt_tokens,
            completion_tokens=completion_tokens,
            total_tokens=total_tokens,
            raw_model=getattr(completion, "model", config.model) or config.model,
        )

    async def close(self) -> None:
        for client in self._clients.values():
            await client.close()
        self._clients.clear()
