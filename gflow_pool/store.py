"""SQLite + 线程锁驱动的 Google Flow 多账号槽位状态存储与原子领号引擎。"""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from pathlib import Path

from .models import AccountConfig, LaneType, SlotState, SlotStatus, TaskRecord
from .privacy import redact_secrets, sanitize_meta


class PoolStore:
    """线程安全 + 进程级 SQLite WAL 持久化账号池存储。"""

    def __init__(self, db_path: str | Path = "pool_state.db"):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._init_schema()

    def _conn(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=30.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA busy_timeout=5000;")
        return conn

    def _init_schema(self) -> None:
        with self._lock, self._conn() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS slots (
                    name TEXT PRIMARY KEY,
                    profile TEXT NOT NULL UNIQUE,
                    lanes_json TEXT NOT NULL,
                    proxy TEXT NOT NULL DEFAULT '',
                    status TEXT NOT NULL DEFAULT 'ready',
                    credits_remaining INTEGER NOT NULL DEFAULT 0,
                    max_credits_per_task INTEGER NOT NULL DEFAULT 120,
                    upload_consented INTEGER NOT NULL DEFAULT 0,
                    agent_centric_allowed INTEGER NOT NULL DEFAULT 0,
                    cooldown_until REAL NOT NULL DEFAULT 0.0,
                    total_succeeded INTEGER NOT NULL DEFAULT 0,
                    total_failed INTEGER NOT NULL DEFAULT 0,
                    last_error TEXT,
                    last_used_at REAL NOT NULL DEFAULT 0.0,
                    notes TEXT NOT NULL DEFAULT ''
                );

                CREATE TABLE IF NOT EXISTS tasks (
                    task_id TEXT PRIMARY KEY,
                    lane TEXT NOT NULL,
                    action TEXT NOT NULL,
                    slot_name TEXT,
                    status TEXT NOT NULL,
                    prompt TEXT NOT NULL DEFAULT '',
                    attempts INTEGER NOT NULL DEFAULT 0,
                    output_files_json TEXT NOT NULL DEFAULT '[]',
                    error TEXT,
                    meta_json TEXT NOT NULL DEFAULT '{}',
                    created_at REAL NOT NULL,
                    finished_at REAL
                );
                """
            )

    def sync_accounts(self, accounts: list[AccountConfig]) -> list[SlotState]:
        """将配置文件同步进数据库：保留已有运行时积分与冷却状态，同时更新配置元数据，且清理残留 BUSY 锁。"""
        with self._lock, self._conn() as conn:
            # 启动恢复：服务重启后清理上次遗留的 BUSY 锁（保留 COOLDOWN / NEEDS_AUTH）
            conn.execute("UPDATE slots SET status='ready' WHERE status='busy'")
            names = [a.name for a in accounts]
            for acc in accounts:
                lanes_json = json.dumps([l.value for l in acc.lanes], ensure_ascii=False)
                row = conn.execute("SELECT name FROM slots WHERE name=?", (acc.name,)).fetchone()
                if row is None:
                    conn.execute(
                        """
                        INSERT INTO slots (
                            name, profile, lanes_json, proxy, status, credits_remaining,
                            max_credits_per_task, upload_consented, agent_centric_allowed, notes
                        ) VALUES (?, ?, ?, ?, 'ready', ?, ?, ?, ?, ?)
                        """,
                        (
                            acc.name,
                            acc.profile,
                            lanes_json,
                            acc.proxy,
                            acc.initial_credits,
                            acc.max_credits_per_task,
                            1 if acc.upload_consented else 0,
                            1 if acc.agent_centric_allowed else 0,
                            acc.notes,
                        ),
                    )
                else:
                    conn.execute(
                        """
                        UPDATE slots SET
                            profile=?, lanes_json=?, proxy=?, max_credits_per_task=?,
                            upload_consented=?, agent_centric_allowed=?, notes=?
                        WHERE name=?
                        """,
                        (
                            acc.profile,
                            lanes_json,
                            acc.proxy,
                            acc.max_credits_per_task,
                            1 if acc.upload_consented else 0,
                            1 if acc.agent_centric_allowed else 0,
                            acc.notes,
                            acc.name,
                        ),
                    )
            if names:
                placeholders = ",".join("?" for _ in names)
                conn.execute(f"DELETE FROM slots WHERE name NOT IN ({placeholders})", names)
        return self.list_slots()

    @staticmethod
    def _row_to_slot(r: sqlite3.Row) -> SlotState:
        return SlotState(
            name=r["name"],
            profile=r["profile"],
            lanes=json.loads(r["lanes_json"]),
            proxy=r["proxy"] or "",
            status=SlotStatus(r["status"]),
            credits_remaining=int(r["credits_remaining"]),
            max_credits_per_task=int(r["max_credits_per_task"]),
            upload_consented=bool(r["upload_consented"]),
            agent_centric_allowed=bool(r["agent_centric_allowed"]),
            cooldown_until=float(r["cooldown_until"]),
            total_succeeded=int(r["total_succeeded"]),
            total_failed=int(r["total_failed"]),
            last_error=redact_secrets(r["last_error"]) if r["last_error"] else None,
            last_used_at=float(r["last_used_at"]),
            notes=r["notes"] or "",
        )

    @staticmethod
    def _row_to_task(r: sqlite3.Row) -> TaskRecord:
        return TaskRecord(
            task_id=r["task_id"],
            lane=r["lane"],
            action=r["action"],
            slot_name=r["slot_name"],
            status=r["status"],
            prompt=r["prompt"],
            attempts=int(r["attempts"]),
            output_files=json.loads(r["output_files_json"] or "[]"),
            error=redact_secrets(r["error"]) if r["error"] else None,
            meta=sanitize_meta(json.loads(r["meta_json"] or "{}")),
            created_at=float(r["created_at"]),
            finished_at=r["finished_at"],
        )

    def _recover_expired_cooldowns(self, conn: sqlite3.Connection, now: float) -> None:
        conn.execute(
            """
            UPDATE slots SET status='ready', cooldown_until=0.0, last_error=NULL
            WHERE status='cooldown' AND cooldown_until <= ?
            """,
            (now,),
        )

    def list_slots(self) -> list[SlotState]:
        with self._lock, self._conn() as conn:
            self._recover_expired_cooldowns(conn, time.time())
            rows = conn.execute("SELECT * FROM slots ORDER BY name ASC").fetchall()
            return [self._row_to_slot(r) for r in rows]

    def acquire_slot(
        self,
        lane: LaneType,
        min_credits: int = 0,
        require_upload_consent: bool = False,
        exclude_slots: set[str] | None = None,
    ) -> SlotState | None:
        """原子挑选并锁定一个匹配链路、额度充足、空闲健康的账号槽位。

        调度优先级：余额充裕优先 + 最久未用槽位轮转，避免单号短时间过载撞风控。
        """
        now = time.time()
        excluded = exclude_slots or set()
        with self._lock, self._conn() as conn:
            self._recover_expired_cooldowns(conn, now)
            rows = conn.execute("SELECT * FROM slots WHERE status='ready'").fetchall()
            candidates: list[SlotState] = []
            for r in rows:
                s = self._row_to_slot(r)
                if s.name in excluded:
                    continue
                if lane.value not in s.lanes:
                    continue
                if require_upload_consent and not s.upload_consented:
                    continue
                if lane != LaneType.IMAGE_DIRECT and s.credits_remaining < min_credits:
                    continue
                candidates.append(s)

            if not candidates:
                return None

            # 先挑最久未使用，同时参考余额权重
            candidates.sort(key=lambda x: (x.last_used_at, -x.credits_remaining))
            chosen = candidates[0]
            res = conn.execute(
                "UPDATE slots SET status='busy', last_used_at=? WHERE name=? AND status='ready'",
                (now, chosen.name),
            )
            if res.rowcount != 1:
                return None
            updated = conn.execute("SELECT * FROM slots WHERE name=?", (chosen.name,)).fetchone()
            return self._row_to_slot(updated) if updated else None

    def release_success(self, slot_name: str, credits_spent: int = 0, new_credits: int | None = None) -> None:
        with self._lock, self._conn() as conn:
            if new_credits is not None:
                conn.execute(
                    """
                    UPDATE slots SET status='ready', credits_remaining=?, total_succeeded=total_succeeded+1,
                    last_error=NULL WHERE name=?
                    """,
                    (max(0, new_credits), slot_name),
                )
            else:
                conn.execute(
                    """
                    UPDATE slots SET status='ready',
                    credits_remaining=MAX(0, credits_remaining - ?),
                    total_succeeded=total_succeeded+1,
                    last_error=NULL WHERE name=?
                    """,
                    (max(0, credits_spent), slot_name),
                )

    def release_idle(self, slot_name: str) -> None:
        """非账号侧原因（如参数超预算未扣除积分）时无损释放回 ready。"""
        with self._lock, self._conn() as conn:
            conn.execute("UPDATE slots SET status='ready' WHERE name=? AND status='busy'", (slot_name,))

    def mark_cooldown(self, slot_name: str, cooldown_seconds: float, reason: str) -> None:
        until = time.time() + max(5.0, cooldown_seconds)
        safe_reason = redact_secrets(reason)[:400]
        with self._lock, self._conn() as conn:
            conn.execute(
                """
                UPDATE slots SET status='cooldown', cooldown_until=?, total_failed=total_failed+1,
                last_error=? WHERE name=?
                """,
                (until, safe_reason, slot_name),
            )

    def mark_needs_auth(self, slot_name: str, reason: str) -> None:
        safe_reason = redact_secrets(reason)[:400]
        with self._lock, self._conn() as conn:
            conn.execute(
                """
                UPDATE slots SET status='needs_auth', cooldown_until=0.0, total_failed=total_failed+1,
                last_error=? WHERE name=?
                """,
                (safe_reason, slot_name),
            )

    def reset_slot(self, slot_name: str, new_credits: int | None = None, upload_consented: bool | None = None) -> SlotState | None:
        """人工点完浏览器弹窗或重新登录后，将熔断账号恢复至池中可用。"""
        with self._lock, self._conn() as conn:
            row = conn.execute("SELECT * FROM slots WHERE name=?", (slot_name,)).fetchone()
            if not row:
                return None
            sets = ["status='ready'", "cooldown_until=0.0", "last_error=NULL"]
            params: list[object] = []
            if new_credits is not None:
                sets.append("credits_remaining=?")
                params.append(max(0, int(new_credits)))
            if upload_consented is not None:
                sets.append("upload_consented=?")
                params.append(1 if upload_consented else 0)
            params.append(slot_name)
            conn.execute(f"UPDATE slots SET {', '.join(sets)} WHERE name=?", params)
            updated = conn.execute("SELECT * FROM slots WHERE name=?", (slot_name,)).fetchone()
            return self._row_to_slot(updated) if updated else None

    def save_task(self, rec: TaskRecord) -> None:
        safe_error = redact_secrets(rec.error) if rec.error else None
        safe_meta = sanitize_meta(rec.meta)
        rec.error = safe_error
        rec.meta = safe_meta
        with self._lock, self._conn() as conn:
            conn.execute(
                """
                INSERT INTO tasks (
                    task_id, lane, action, slot_name, status, prompt, attempts,
                    output_files_json, error, meta_json, created_at, finished_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(task_id) DO UPDATE SET
                    slot_name=excluded.slot_name,
                    status=excluded.status,
                    attempts=excluded.attempts,
                    output_files_json=excluded.output_files_json,
                    error=excluded.error,
                    meta_json=excluded.meta_json,
                    finished_at=excluded.finished_at
                """,
                (
                    rec.task_id,
                    rec.lane,
                    rec.action,
                    rec.slot_name,
                    rec.status,
                    rec.prompt,
                    rec.attempts,
                    json.dumps(rec.output_files, ensure_ascii=False),
                    safe_error,
                    json.dumps(safe_meta, ensure_ascii=False),
                    rec.created_at,
                    rec.finished_at,
                ),
            )

    def list_tasks(self, limit: int = 30) -> list[TaskRecord]:
        with self._lock, self._conn() as conn:
            rows = conn.execute(
                "SELECT * FROM tasks ORDER BY created_at DESC LIMIT ?", (max(1, limit),)
            ).fetchall()
            return [self._row_to_task(r) for r in rows]
