"""带原子幂等账本（idempotency_ledger）的沙箱事务存储，覆盖 INSERT/UPDATE/DELETE。"""

from __future__ import annotations

import json
import sqlite3
import uuid
from typing import Any

from personal_agent.db.models import canonical_json, utc_now_iso
from personal_agent.db.schema import SANDBOX_SCHEMA_SQL
from personal_agent.db.sqlite import SingleWriterSQLite


class SandboxStore:
    """基于 sandbox.db 与 idempotency_ledger 的原子 CRUD 业务存储。"""

    def __init__(self, db: SingleWriterSQLite) -> None:
        self.db = db

    async def init_schema(self) -> None:
        await self.db.execute_script(SANDBOX_SCHEMA_SQL)

    async def integrity_check(self) -> list[str]:
        return await self.db.integrity_check()

    async def reset(self) -> None:
        def _tx(conn: sqlite3.Connection) -> None:
            for table in (
                "idempotency_ledger",
                "emails",
                "calendar_events",
                "watched_pages",
                "contacts",
            ):
                conn.execute(f"DELETE FROM {table};")

        await self.db.write_transaction(_tx)

    async def lookup_idempotency(self, idempotency_key: str) -> dict[str, Any] | None:
        """只读对账原语，统一支持 INSERT、UPDATE 与 DELETE 操作的幂等核验。"""

        def _q(conn: sqlite3.Connection) -> dict[str, Any] | None:
            row = conn.execute(
                "SELECT result_json FROM idempotency_ledger WHERE idempotency_key = ?",
                (idempotency_key,),
            ).fetchone()
            if row is None:
                return None
            return json.loads(row["result_json"])

        return await self.db.read(_q)

    async def list_ledger_entries(self) -> list[dict[str, Any]]:
        def _q(conn: sqlite3.Connection) -> list[dict[str, Any]]:
            rows = conn.execute(
                "SELECT * FROM idempotency_ledger ORDER BY created_at ASC"
            ).fetchall()
            return [dict(r) for r in rows]

        return await self.db.read(_q)

    # ------------------------------------------------------------------
    # 邮件（Emails）
    # ------------------------------------------------------------------
    async def seed_email(
        self,
        *,
        email_id: str | None = None,
        thread_id: str | None = None,
        sender: str,
        recipient: str,
        subject: str,
        body: str,
        folder: str = "INBOX",
    ) -> dict[str, Any]:
        eid = email_id or f"mail_{uuid.uuid4().hex[:10]}"
        tid = thread_id or f"thr_{uuid.uuid4().hex[:10]}"
        now = utc_now_iso()

        def _tx(conn: sqlite3.Connection) -> dict[str, Any]:
            conn.execute(
                """
                INSERT INTO emails (id, thread_id, sender, recipient, subject, body, folder, updated_at, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (eid, tid, sender, recipient, subject, body, folder, now, now),
            )
            return dict(conn.execute("SELECT * FROM emails WHERE id = ?", (eid,)).fetchone())

        return await self.db.write_transaction(_tx)

    async def list_emails(self, folder: str | None = None) -> list[dict[str, Any]]:
        def _q(conn: sqlite3.Connection) -> list[dict[str, Any]]:
            if folder is not None:
                rows = conn.execute(
                    "SELECT * FROM emails WHERE folder = ? ORDER BY created_at ASC",
                    (folder,),
                ).fetchall()
            else:
                rows = conn.execute("SELECT * FROM emails ORDER BY created_at ASC").fetchall()
            return [dict(r) for r in rows]

        return await self.db.read(_q)

    async def send_email(
        self,
        *,
        idempotency_key: str,
        sender: str,
        recipient: str,
        subject: str,
        body: str,
        thread_id: str | None = None,
    ) -> dict[str, Any]:
        """在单个 SQLite 事务中幂等写入 emails 与 idempotency_ledger。"""
        now = utc_now_iso()
        eid = f"mail_{uuid.uuid4().hex[:10]}"
        tid = thread_id or f"thr_{uuid.uuid4().hex[:10]}"

        def _tx(conn: sqlite3.Connection) -> dict[str, Any]:
            existing = conn.execute(
                "SELECT result_json FROM idempotency_ledger WHERE idempotency_key = ?",
                (idempotency_key,),
            ).fetchone()
            if existing is not None:
                return json.loads(existing["result_json"])

            conn.execute(
                """
                INSERT INTO emails (id, thread_id, sender, recipient, subject, body, folder, updated_at, created_at)
                VALUES (?, ?, ?, ?, ?, ?, 'SENT', ?, ?)
                """,
                (eid, tid, sender, recipient, subject, body, now, now),
            )
            result = {
                "ok": True,
                "operation": "send_email",
                "email_id": eid,
                "thread_id": tid,
                "recipient": recipient,
                "subject": subject,
            }
            conn.execute(
                """
                INSERT INTO idempotency_ledger (idempotency_key, operation, target_table, target_id, result_json, created_at)
                VALUES (?, 'send_email', 'emails', ?, ?, ?)
                """,
                (idempotency_key, eid, canonical_json(result), now),
            )
            return result

        return await self.db.write_transaction(_tx)

    async def save_draft(
        self,
        *,
        idempotency_key: str,
        sender: str,
        recipient: str,
        subject: str,
        body: str,
        thread_id: str | None = None,
    ) -> dict[str, Any]:
        """在单个 SQLite 事务中幂等保存邮件草稿并写入 idempotency_ledger。"""
        now = utc_now_iso()
        eid = f"draft_{uuid.uuid4().hex[:10]}"
        tid = thread_id or f"thr_{uuid.uuid4().hex[:10]}"

        def _tx(conn: sqlite3.Connection) -> dict[str, Any]:
            existing = conn.execute(
                "SELECT result_json FROM idempotency_ledger WHERE idempotency_key = ?",
                (idempotency_key,),
            ).fetchone()
            if existing is not None:
                return json.loads(existing["result_json"])

            conn.execute(
                """
                INSERT INTO emails (id, thread_id, sender, recipient, subject, body, folder, updated_at, created_at)
                VALUES (?, ?, ?, ?, ?, ?, 'DRAFT', ?, ?)
                """,
                (eid, tid, sender, recipient, subject, body, now, now),
            )
            result = {
                "ok": True,
                "operation": "save_draft",
                "email_id": eid,
                "thread_id": tid,
                "recipient": recipient,
                "subject": subject,
                "folder": "DRAFT",
            }
            conn.execute(
                """
                INSERT INTO idempotency_ledger (idempotency_key, operation, target_table, target_id, result_json, created_at)
                VALUES (?, 'save_draft', 'emails', ?, ?, ?)
                """,
                (idempotency_key, eid, canonical_json(result), now),
            )
            return result

        return await self.db.write_transaction(_tx)

    # ------------------------------------------------------------------
    # 日历事件（INSERT、UPDATE、DELETE 均受 idempotency_ledger 保护）
    # ------------------------------------------------------------------
    async def list_calendar_events(self) -> list[dict[str, Any]]:
        def _q(conn: sqlite3.Connection) -> list[dict[str, Any]]:
            rows = conn.execute(
                "SELECT * FROM calendar_events ORDER BY start_time ASC"
            ).fetchall()
            out: list[dict[str, Any]] = []
            for r in rows:
                d = dict(r)
                d["attendees"] = json.loads(d.pop("attendees_json"))
                out.append(d)
            return out

        return await self.db.read(_q)

    async def get_calendar_event(self, event_id: str) -> dict[str, Any] | None:
        def _q(conn: sqlite3.Connection) -> dict[str, Any] | None:
            row = conn.execute(
                "SELECT * FROM calendar_events WHERE id = ?",
                (event_id,),
            ).fetchone()
            if row is None:
                return None
            d = dict(row)
            d["attendees"] = json.loads(d.pop("attendees_json"))
            return d

        return await self.db.read(_q)

    async def create_calendar_event(
        self,
        *,
        idempotency_key: str,
        title: str,
        start_time: str,
        end_time: str,
        attendees: list[str] | None = None,
        notes: str = "",
        event_id: str | None = None,
    ) -> dict[str, Any]:
        now = utc_now_iso()
        cid = event_id or f"evt_{uuid.uuid4().hex[:10]}"
        att = attendees or []

        def _tx(conn: sqlite3.Connection) -> dict[str, Any]:
            existing = conn.execute(
                "SELECT result_json FROM idempotency_ledger WHERE idempotency_key = ?",
                (idempotency_key,),
            ).fetchone()
            if existing is not None:
                return json.loads(existing["result_json"])

            conn.execute(
                """
                INSERT INTO calendar_events (id, title, start_time, end_time, attendees_json, notes, version, updated_at, created_at)
                VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?)
                """,
                (cid, title, start_time, end_time, canonical_json(att), notes, now, now),
            )
            result = {
                "ok": True,
                "operation": "create_calendar_event",
                "event_id": cid,
                "title": title,
                "version": 1,
            }
            conn.execute(
                """
                INSERT INTO idempotency_ledger (idempotency_key, operation, target_table, target_id, result_json, created_at)
                VALUES (?, 'create_calendar_event', 'calendar_events', ?, ?, ?)
                """,
                (idempotency_key, cid, canonical_json(result), now),
            )
            return result

        return await self.db.write_transaction(_tx)

    async def update_calendar_event(
        self,
        *,
        idempotency_key: str,
        event_id: str,
        title: str | None = None,
        start_time: str | None = None,
        end_time: str | None = None,
        attendees: list[str] | None = None,
        notes: str | None = None,
    ) -> dict[str, Any]:
        now = utc_now_iso()

        def _tx(conn: sqlite3.Connection) -> dict[str, Any]:
            existing = conn.execute(
                "SELECT result_json FROM idempotency_ledger WHERE idempotency_key = ?",
                (idempotency_key,),
            ).fetchone()
            if existing is not None:
                return json.loads(existing["result_json"])

            row = conn.execute(
                "SELECT * FROM calendar_events WHERE id = ?",
                (event_id,),
            ).fetchone()
            if row is None:
                raise KeyError(f"Calendar event {event_id} not found")

            new_title = title if title is not None else row["title"]
            new_start = start_time if start_time is not None else row["start_time"]
            new_end = end_time if end_time is not None else row["end_time"]
            new_att = (
                canonical_json(attendees)
                if attendees is not None
                else row["attendees_json"]
            )
            new_notes = notes if notes is not None else row["notes"]
            new_version = int(row["version"]) + 1

            conn.execute(
                """
                UPDATE calendar_events
                SET title = ?, start_time = ?, end_time = ?, attendees_json = ?,
                    notes = ?, version = ?, updated_at = ?
                WHERE id = ?
                """,
                (new_title, new_start, new_end, new_att, new_notes, new_version, now, event_id),
            )
            result = {
                "ok": True,
                "operation": "update_calendar_event",
                "event_id": event_id,
                "title": new_title,
                "version": new_version,
            }
            conn.execute(
                """
                INSERT INTO idempotency_ledger (idempotency_key, operation, target_table, target_id, result_json, created_at)
                VALUES (?, 'update_calendar_event', 'calendar_events', ?, ?, ?)
                """,
                (idempotency_key, event_id, canonical_json(result), now),
            )
            return result

        return await self.db.write_transaction(_tx)

    async def delete_calendar_event(
        self,
        *,
        idempotency_key: str,
        event_id: str,
    ) -> dict[str, Any]:
        """幂等 DELETE：即使记录已被删除，仍可通过 idempotency_ledger 证明已执行。"""
        now = utc_now_iso()

        def _tx(conn: sqlite3.Connection) -> dict[str, Any]:
            existing = conn.execute(
                "SELECT result_json FROM idempotency_ledger WHERE idempotency_key = ?",
                (idempotency_key,),
            ).fetchone()
            if existing is not None:
                return json.loads(existing["result_json"])

            row = conn.execute(
                "SELECT id, title FROM calendar_events WHERE id = ?",
                (event_id,),
            ).fetchone()
            if row is None:
                raise KeyError(f"Calendar event {event_id} not found")

            conn.execute("DELETE FROM calendar_events WHERE id = ?", (event_id,))
            result = {
                "ok": True,
                "operation": "delete_calendar_event",
                "event_id": event_id,
                "deleted_title": row["title"],
            }
            conn.execute(
                """
                INSERT INTO idempotency_ledger (idempotency_key, operation, target_table, target_id, result_json, created_at)
                VALUES (?, 'delete_calendar_event', 'calendar_events', ?, ?, ?)
                """,
                (idempotency_key, event_id, canonical_json(result), now),
            )
            return result

        return await self.db.write_transaction(_tx)

    # ------------------------------------------------------------------
    # 邮件线程与联系人、监控页查询（支撑策略与 TOCTOU 前置条件校验）
    # ------------------------------------------------------------------
    async def get_thread_latest_email_id(self, thread_id: str) -> str | None:
        """返回指定邮件线程中最新一封邮件的 ID，用于跨天回复前置条件校验。"""

        def _q(conn: sqlite3.Connection) -> str | None:
            row = conn.execute(
                """
                SELECT id FROM emails
                WHERE thread_id = ?
                ORDER BY created_at DESC, rowid DESC
                LIMIT 1
                """,
                (thread_id,),
            ).fetchone()
            return str(row["id"]) if row is not None else None

        return await self.db.read(_q)

    # ------------------------------------------------------------------
    # 联系人（Contacts）
    # ------------------------------------------------------------------
    async def upsert_contact(self, email: str, name: str, trust_group: str) -> None:
        def _tx(conn: sqlite3.Connection) -> None:
            conn.execute(
                """
                INSERT INTO contacts (email, name, trust_group)
                VALUES (?, ?, ?)
                ON CONFLICT(email) DO UPDATE SET name = excluded.name, trust_group = excluded.trust_group
                """,
                (email.lower(), name, trust_group),
            )

        await self.db.write_transaction(_tx)

    async def get_contact(self, email: str) -> dict[str, Any] | None:
        def _q(conn: sqlite3.Connection) -> dict[str, Any] | None:
            row = conn.execute(
                "SELECT * FROM contacts WHERE email = ?",
                (email.strip().lower(),),
            ).fetchone()
            return dict(row) if row is not None else None

        return await self.db.read(_q)

    async def list_contacts(self) -> list[dict[str, Any]]:
        def _q(conn: sqlite3.Connection) -> list[dict[str, Any]]:
            rows = conn.execute("SELECT * FROM contacts ORDER BY email ASC").fetchall()
            return [dict(r) for r in rows]

        return await self.db.read(_q)

    # ------------------------------------------------------------------
    # 监控网页（Watched Pages）
    # ------------------------------------------------------------------
    async def upsert_watched_page(
        self,
        *,
        url: str,
        domain: str,
        mode: str = "SANDBOX",
        last_hash: str | None = None,
        last_text: str | None = None,
        page_id: str | None = None,
    ) -> dict[str, Any]:
        pid = page_id or f"page_{uuid.uuid4().hex[:10]}"
        now = utc_now_iso()

        def _tx(conn: sqlite3.Connection) -> dict[str, Any]:
            conn.execute(
                """
                INSERT INTO watched_pages (id, url, domain, mode, last_hash, last_text, last_checked_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(url) DO UPDATE SET
                    domain = excluded.domain,
                    mode = excluded.mode,
                    last_hash = COALESCE(excluded.last_hash, watched_pages.last_hash),
                    last_text = COALESCE(excluded.last_text, watched_pages.last_text),
                    last_checked_at = excluded.last_checked_at
                """,
                (pid, url, domain.lower(), mode, last_hash, last_text, now),
            )
            row = conn.execute("SELECT * FROM watched_pages WHERE url = ?", (url,)).fetchone()
            return dict(row)

        return await self.db.write_transaction(_tx)

    async def list_watched_pages(self) -> list[dict[str, Any]]:
        def _q(conn: sqlite3.Connection) -> list[dict[str, Any]]:
            rows = conn.execute("SELECT * FROM watched_pages ORDER BY url ASC").fetchall()
            return [dict(r) for r in rows]

        return await self.db.read(_q)

    async def get_watched_page_by_url(self, url: str) -> dict[str, Any] | None:
        def _q(conn: sqlite3.Connection) -> dict[str, Any] | None:
            row = conn.execute("SELECT * FROM watched_pages WHERE url = ?", (url,)).fetchone()
            return dict(row) if row is not None else None

        return await self.db.read(_q)

    async def set_sandbox_page_content(self, url: str, content: str) -> dict[str, Any]:
        """更新沙箱监控页的最新内容（保留旧 last_hash，供下一次抓取检测变化）。"""
        now = utc_now_iso()

        def _tx(conn: sqlite3.Connection) -> dict[str, Any]:
            cur = conn.execute(
                "UPDATE watched_pages SET last_text = ?, last_checked_at = ? WHERE url = ?",
                (content, now, url),
            )
            if cur.rowcount != 1:
                raise KeyError(f"Watched page not found: {url}")
            row = conn.execute("SELECT * FROM watched_pages WHERE url = ?", (url,)).fetchone()
            return dict(row)

        return await self.db.write_transaction(_tx)

    async def record_watched_page_check(
        self,
        *,
        url: str,
        content_hash: str,
        clean_text: str,
    ) -> dict[str, Any]:
        """更新监控页最新抓取哈希与纯文本快照。"""
        now = utc_now_iso()

        def _tx(conn: sqlite3.Connection) -> dict[str, Any]:
            cur = conn.execute(
                """
                UPDATE watched_pages
                SET last_hash = ?, last_text = ?, last_checked_at = ?
                WHERE url = ?
                """,
                (content_hash, clean_text, now, url),
            )
            if cur.rowcount != 1:
                raise KeyError(f"Watched page not found: {url}")
            row = conn.execute("SELECT * FROM watched_pages WHERE url = ?", (url,)).fetchone()
            return dict(row)

        return await self.db.write_transaction(_tx)
