"""独立 stdio MCP 子进程：网页监控与只读抓取服务（page_watcher，支持 SANDBOX 与白名单 LIVE_HTTP/RSS）。"""

from __future__ import annotations

import argparse
import asyncio
import xml.etree.ElementTree as ET
from typing import Any
from urllib.parse import urlparse

import httpx

from personal_agent.db.models import sha256_hex
from personal_agent.db.sandbox_store import SandboxStore
from personal_agent.db.sqlite import SingleWriterSQLite
from personal_agent.mcp_servers.protocol import StdioMCPServer
from personal_agent.tools.registry import strip_html


def _extract_rss_or_html_text(raw_body: str, content_type: str = "") -> str:
    """将 RSS/Atom XML 或 HTML 清洗为确定性纯文本，供哈希变化检测与截断使用。"""
    stripped = raw_body.lstrip()
    is_xml = (
        "xml" in content_type.lower()
        or "rss" in content_type.lower()
        or stripped.startswith("<?xml")
        or stripped.startswith("<rss")
        or stripped.startswith("<feed")
    )
    if is_xml:
        try:
            root = ET.fromstring(raw_body)
            lines: list[str] = []
            for item in root.iter():
                tag = item.tag.split("}")[-1].lower()
                if tag in ("item", "entry"):
                    title = ""
                    desc = ""
                    for child in item:
                        ctag = child.tag.split("}")[-1].lower()
                        if ctag == "title" and child.text:
                            title = strip_html(child.text)
                        elif ctag in ("description", "summary", "content") and child.text:
                            desc = strip_html(child.text)
                    entry = f"{title}: {desc}".strip(": ")
                    if entry:
                        lines.append(entry)
            if lines:
                return "\n".join(lines)
        except ET.ParseError:
            pass
    return strip_html(raw_body)


def build_page_watcher_mcp_server(
    sandbox: SandboxStore,
    *,
    allowed_domains: frozenset[str] = frozenset(),
    http_timeout_seconds: float = 10.0,
) -> StdioMCPServer:
    server = StdioMCPServer("page_watcher")

    async def _list_watched_pages(_args: dict[str, Any]) -> dict[str, Any]:
        pages = await sandbox.list_watched_pages()
        return {"pages": pages, "count": len(pages)}

    async def _register_watched_page(args: dict[str, Any]) -> dict[str, Any]:
        url = str(args["url"]).strip()
        mode = str(args.get("mode", "SANDBOX")).upper()
        if mode not in ("SANDBOX", "LIVE_HTTP"):
            raise ValueError(f"Unsupported watched page mode: {mode}")
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
        if parsed.scheme not in ("http", "https") or not host:
            raise ValueError(f"Invalid http/https URL: {url}")
        if mode == "LIVE_HTTP" and allowed_domains and host not in allowed_domains:
            raise PermissionError(
                f"Domain '{host}' is not in LIVE_HTTP allowlist ({sorted(allowed_domains)})"
            )
        page = await sandbox.upsert_watched_page(
            url=url,
            domain=host,
            mode=mode,
            last_text=str(args["initial_text"]) if args.get("initial_text") is not None else None,
        )
        return {"ok": True, "page": page}

    async def _fetch_webpage(args: dict[str, Any]) -> dict[str, Any]:
        url = str(args["url"]).strip()
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
        if parsed.scheme not in ("http", "https") or not host:
            raise ValueError(f"Invalid http/https URL: {url}")

        page = await sandbox.get_watched_page_by_url(url)
        prev_hash = page["last_hash"] if page is not None else None

        if page is not None and page["mode"] == "SANDBOX":
            raw_text = str(page.get("last_text") or "")
            clean_text = _extract_rss_or_html_text(raw_text)
            new_hash = sha256_hex(clean_text)
            changed = prev_hash is not None and prev_hash != new_hash
            first_check = prev_hash is None
            await sandbox.record_watched_page_check(
                url=url,
                content_hash=new_hash,
                clean_text=clean_text,
            )
            return {
                "ok": True,
                "url": url,
                "mode": "SANDBOX",
                "text": clean_text,
                "content_hash": new_hash,
                "previous_hash": prev_hash,
                "changed": changed,
                "first_check": first_check,
            }

        # LIVE_HTTP 模式（或未预注册但在白名单内由 TRUSTED 上下文放行的只读抓取）
        if host not in allowed_domains:
            raise PermissionError(
                f"LIVE_HTTP fetch blocked: domain '{host}' is not in allowlist"
            )

        async with httpx.AsyncClient(
            timeout=http_timeout_seconds,
            follow_redirects=False,  # 禁止重定向逃逸域名白名单
        ) as client:
            resp = await client.get(url)
            resp.raise_for_status()
            content_type = resp.headers.get("content-type", "")
            clean_text = _extract_rss_or_html_text(resp.text, content_type)

        new_hash = sha256_hex(clean_text)
        changed = prev_hash is not None and prev_hash != new_hash
        first_check = prev_hash is None
        if page is not None:
            await sandbox.record_watched_page_check(
                url=url,
                content_hash=new_hash,
                clean_text=clean_text,
            )
        return {
            "ok": True,
            "url": url,
            "mode": "LIVE_HTTP",
            "status_code": resp.status_code,
            "text": clean_text,
            "content_hash": new_hash,
            "previous_hash": prev_hash,
            "changed": changed,
            "first_check": first_check,
        }

    server.register_tool(
        name="list_watched_pages",
        description="List pre-registered watched web pages and their last checked status.",
        input_schema={"type": "object", "properties": {}},
        handler=_list_watched_pages,
    )
    server.register_tool(
        name="register_watched_page",
        description="Register a web page URL for monitoring in SANDBOX or allowlisted LIVE_HTTP mode.",
        input_schema={
            "type": "object",
            "properties": {
                "url": {"type": "string"},
                "mode": {"type": "string", "enum": ["SANDBOX", "LIVE_HTTP"]},
                "initial_text": {"type": "string"},
            },
            "required": ["url"],
        },
        handler=_register_watched_page,
    )
    server.register_tool(
        name="fetch_webpage",
        description="Fetch a watched webpage or RSS feed (read-only) and detect content changes.",
        input_schema={
            "type": "object",
            "properties": {"url": {"type": "string"}},
            "required": ["url"],
        },
        handler=_fetch_webpage,
    )
    return server


async def _main() -> None:
    parser = argparse.ArgumentParser(description="Page Watcher stdio MCP Server")
    parser.add_argument("--sandbox-db", required=True)
    parser.add_argument(
        "--allowed-domains",
        default="",
        help="Comma-separated allowlist of domains permitted for LIVE_HTTP read-only fetches",
    )
    parser.add_argument("--http-timeout", type=float, default=10.0)
    args = parser.parse_args()

    allowed = frozenset(
        d.strip().lower() for d in args.allowed_domains.split(",") if d.strip()
    )
    db = SingleWriterSQLite(args.sandbox_db)
    sandbox = SandboxStore(db)
    try:
        await sandbox.init_schema()
        server = build_page_watcher_mcp_server(
            sandbox,
            allowed_domains=allowed,
            http_timeout_seconds=args.http_timeout,
        )
        await server.serve_stdio()
    finally:
        db.close()


if __name__ == "__main__":
    asyncio.run(_main())
