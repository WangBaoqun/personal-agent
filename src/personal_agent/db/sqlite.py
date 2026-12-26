"""单写多读的异步 SQLite WAL 存储引擎。"""

from __future__ import annotations

import asyncio
import queue
import sqlite3
import threading
from collections.abc import Callable
from pathlib import Path
from typing import Any, TypeVar

from personal_agent.db.schema import WAL_PRAGMAS

T = TypeVar("T")


def _configure_connection(conn: sqlite3.Connection, read_only: bool = False) -> None:
    conn.row_factory = sqlite3.Row
    for pragma in WAL_PRAGMAS:
        conn.execute(pragma)
    if read_only:
        conn.execute("PRAGMA query_only = ON;")


class SingleWriterSQLite:
    """通过单个专用写线程与 BEGIN IMMEDIATE 串行化全部写操作。

    读操作在短生命周期的 WAL 连接上并发执行，因此读者不会阻塞写线程，
    写线程也不会在进程内遭遇 SQLITE_BUSY 争用。
    """

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._queue: queue.Queue[
            tuple[Callable[[sqlite3.Connection], Any], asyncio.AbstractEventLoop, asyncio.Future[Any]]
            | None
        ] = queue.Queue()
        self._closed = False
        self._ready = threading.Event()
        self._init_error: BaseException | None = None
        self._writer_thread = threading.Thread(
            target=self._writer_loop,
            name=f"sqlite-writer-{self.db_path.name}",
            daemon=True,
        )
        self._writer_thread.start()
        self._ready.wait()
        if self._init_error is not None:
            raise self._init_error

    def _writer_loop(self) -> None:
        conn: sqlite3.Connection | None = None
        try:
            conn = sqlite3.connect(
                str(self.db_path),
                isolation_level=None,  # 显式使用 BEGIN IMMEDIATE / COMMIT / ROLLBACK
                check_same_thread=True,
            )
            _configure_connection(conn, read_only=False)
        except BaseException as exc:  # pragma: no cover - 启动阶段防御性分支
            self._init_error = exc
            self._ready.set()
            return

        self._ready.set()
        try:
            while True:
                item = self._queue.get()
                if item is None:
                    break
                fn, loop, fut = item
                if fut.cancelled():
                    continue
                try:
                    result = fn(conn)
                except BaseException as exc:
                    if not fut.done():
                        loop.call_soon_threadsafe(fut.set_exception, exc)
                else:
                    if not fut.done():
                        loop.call_soon_threadsafe(fut.set_result, result)
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass

    async def execute_script(self, script_sql: str) -> None:
        """在写线程中执行 DDL 或多语句迁移脚本。"""

        def _run(conn: sqlite3.Connection) -> None:
            conn.executescript(script_sql)
            # executescript 会重置隐式状态，因此需要重新应用 PRAGMA。
            for pragma in WAL_PRAGMAS:
                conn.execute(pragma)

        await self._submit_write(_run)

    async def write_transaction(self, fn: Callable[[sqlite3.Connection], T]) -> T:
        """在 BEGIN IMMEDIATE 事务内原子执行 `fn(conn)`。"""

        def _tx(conn: sqlite3.Connection) -> T:
            conn.execute("BEGIN IMMEDIATE;")
            try:
                res = fn(conn)
                conn.execute("COMMIT;")
                return res
            except BaseException:
                if conn.in_transaction:
                    conn.execute("ROLLBACK;")
                raise

        return await self._submit_write(_tx)

    async def _submit_write(self, fn: Callable[[sqlite3.Connection], T]) -> T:
        if self._closed:
            raise RuntimeError(f"Database {self.db_path} is closed")
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[T] = loop.create_future()
        self._queue.put((fn, loop, fut))
        return await fut

    async def read(self, fn: Callable[[sqlite3.Connection], T]) -> T:
        """基于 WAL 模式并发执行只读查询。"""
        if self._closed:
            raise RuntimeError(f"Database {self.db_path} is closed")

        def _read_sync() -> T:
            conn = sqlite3.connect(str(self.db_path), isolation_level=None)
            try:
                _configure_connection(conn, read_only=True)
                return fn(conn)
            finally:
                conn.close()

        return await asyncio.to_thread(_read_sync)

    async def integrity_check(self) -> list[str]:
        """执行 PRAGMA integrity_check 并返回结果行（健康时为 ['ok']）。"""

        def _check(conn: sqlite3.Connection) -> list[str]:
            rows = conn.execute("PRAGMA integrity_check;").fetchall()
            return [str(row[0]) for row in rows]

        return await self.read(_check)

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        self._queue.put(None)
        self._writer_thread.join(timeout=5.0)
