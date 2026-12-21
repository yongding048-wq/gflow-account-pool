"""SQLite + 线程锁 + 跨进程 PID 隔离驱动的 Google Flow 多账号槽位状态存储与原子领号引擎。"""

from __future__ import annotations

import base64
import ctypes
import hashlib
import hmac
import json
import logging
import os
import secrets
import sqlite3
import threading
import time
from contextlib import closing, contextmanager
from pathlib import Path
from typing import Iterator

from .models import AccountConfig, LaneType, SlotState, SlotStatus, TaskRecord
from .privacy import redact_secrets, sanitize_meta

logger = logging.getLogger(__name__)


def _is_pid_alive(pid: int) -> bool:
    """跨平台探测进程 PID 是否仍然存活（用于多进程共享池时避免误清活进程持有的 busy 锁）。"""
    if pid <= 0:
        return False
    if os.name == "nt":
        PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
        STILL_ACTIVE = 259
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
        if not handle:
            err = ctypes.get_last_error()
            return err == 5  # ERROR_ACCESS_DENIED 表明进程存在但受权限保护
        try:
            exit_code = ctypes.c_ulong()
            if kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code)):
                return exit_code.value == STILL_ACTIVE
            return True
        finally:
            kernel32.CloseHandle(handle)
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def _keystream(key: bytes, nonce: bytes, length: int) -> bytes:
    """使用纯标准库 SHA-256 构造与明文等长的计数器密钥流。"""
    chunks: list[bytes] = []
    counter = 0
    while sum(len(c) for c in chunks) < length:
        block = hashlib.sha256(key + nonce + counter.to_bytes(4, "big")).digest()
        chunks.append(block)
        counter += 1
    return b"".join(chunks)[:length]


class PoolStore:
    """线程安全 + 跨进程 SQLite WAL 持久化账号池存储（含句柄显式关闭与本地代理落库密封）。"""

    _SEAL_PREFIX = "enc:v1:"

    def __init__(self, db_path: str | Path = "pool_state.db"):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.key_path = self.db_path.parent / ".pool_local.key"
        self._lock = threading.RLock()
        self._local_key = self._load_or_create_key()
        self._init_schema()

    def _load_or_create_key(self) -> bytes:
        with self._lock:
            if self.key_path.exists():
                raw = self.key_path.read_bytes()
                if len(raw) >= 32:
                    return raw[:32]
            key = secrets.token_bytes(32)
            tmp_key = self.key_path.with_name(f".pool_local.{os.getpid()}.{secrets.token_hex(4)}.tmp")
            try:
                fd = os.open(str(tmp_key), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, "wb") as fh:
                    fh.write(key)
                try:
                    # 硬链接原子占位：仅当目标不存在时成功，绝不覆盖并发进程刚创建的密钥
                    os.link(str(tmp_key), str(self.key_path))
                    return key
                except FileExistsError:
                    pass
                except OSError:
                    # 不支持硬链接的文件系统回退到 O_CREAT | O_EXCL 排他创建
                    try:
                        kfd = os.open(str(self.key_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                        with os.fdopen(kfd, "wb") as kfh:
                            kfh.write(key)
                        return key
                    except FileExistsError:
                        pass
            finally:
                if tmp_key.exists():
                    tmp_key.unlink(missing_ok=True)

            # 并发进程抢先创建了密钥，等待极短落盘窗口后读取
            for _ in range(20):
                if self.key_path.exists():
                    raw = self.key_path.read_bytes()
                    if len(raw) >= 32:
                        return raw[:32]
                time.sleep(0.01)
            raise RuntimeError(f"并发创建本地加密密钥失败: {self.key_path.name}")

    def _seal_proxy(self, raw_proxy: str) -> str:
        """将明文代理配置密封后落库，防止 SQLite 数据库文件被拷贝直读泄露代理账密。"""
        if not raw_proxy:
            return ""
        pt = raw_proxy.encode("utf-8")
        nonce = secrets.token_bytes(16)
        ks = _keystream(self._local_key, nonce, len(pt))
        ct = bytes(a ^ b for a, b in zip(pt, ks))
        mac = hmac.new(self._local_key, b"proxy-v1" + nonce + ct, hashlib.sha256).digest()
        return (
            f"{self._SEAL_PREFIX}"
            f"{base64.urlsafe_b64encode(nonce).decode('ascii')}:"
            f"{base64.urlsafe_b64encode(ct).decode('ascii')}:"
            f"{base64.urlsafe_b64encode(mac).decode('ascii')}"
        )

    def _unseal_proxy(self, stored: str | None) -> str:
        """将库内密封的代理还原给授权运行时（外部展示仍须经 ``to_public_dict()`` 脱敏）。"""
        if not stored:
            return ""
        if not stored.startswith(self._SEAL_PREFIX):
            return stored
        body = stored[len(self._SEAL_PREFIX) :]
        parts = body.split(":")
        if len(parts) != 3:
            logger.warning("代理字段密封格式损坏，已安全降级为空")
            return ""
        try:
            nonce = base64.urlsafe_b64decode(parts[0].encode("ascii"))
            ct = base64.urlsafe_b64decode(parts[1].encode("ascii"))
            mac = base64.urlsafe_b64decode(parts[2].encode("ascii"))
        except Exception as exc:
            logger.warning("代理字段解码失败，已安全降级为空: %s", redact_secrets(str(exc)))
            return ""
        expected_mac = hmac.new(self._local_key, b"proxy-v1" + nonce + ct, hashlib.sha256).digest()
        if not hmac.compare_digest(mac, expected_mac):
            logger.warning("代理密封校验未通过（可能跨机拷贝或密钥已更换），已拒绝明文解封")
            return ""
        ks = _keystream(self._local_key, nonce, len(ct))
        pt = bytes(a ^ b for a, b in zip(ct, ks))
        return pt.decode("utf-8", errors="replace")

    def _conn(self) -> sqlite3.Connection:
        conn = sqlite3.connect(
            str(self.db_path),
            timeout=30.0,
            isolation_level=None,
            check_same_thread=False,
        )
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA busy_timeout=5000;")
        return conn

    @contextmanager
    def _tx(self, immediate: bool = False) -> Iterator[sqlite3.Connection]:
        """线程锁 + 显式事务 + closing() 确保每次操作必定提交/回滚并关闭句柄。"""
        with self._lock, closing(self._conn()) as conn:
            conn.execute("BEGIN IMMEDIATE" if immediate else "BEGIN")
            try:
                yield conn
            except Exception:
                conn.rollback()
                raise
            else:
                conn.commit()

    def _init_schema(self) -> None:
        with self._tx(immediate=True) as conn:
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
                    notes TEXT NOT NULL DEFAULT '',
                    owner_pid INTEGER NOT NULL DEFAULT 0,
                    locked_at REAL NOT NULL DEFAULT 0.0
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
            cols = {r["name"] for r in conn.execute("PRAGMA table_info(slots)").fetchall()}
            if "owner_pid" not in cols:
                conn.execute("ALTER TABLE slots ADD COLUMN owner_pid INTEGER NOT NULL DEFAULT 0")
            if "locked_at" not in cols:
                conn.execute("ALTER TABLE slots ADD COLUMN locked_at REAL NOT NULL DEFAULT 0.0")

    def sync_accounts(
        self,
        accounts: list[AccountConfig],
        stale_busy_sec: float = 1800.0,
    ) -> list[SlotState]:
        """同步配置文件到数据库，并仅清理已退出进程或超时的僵死 BUSY 锁，绝不踩踏活跃进程。"""
        now = time.time()
        with self._tx(immediate=True) as conn:
            busy_rows = conn.execute("SELECT name, owner_pid, locked_at FROM slots WHERE status='busy'").fetchall()
            for row in busy_rows:
                pid = int(row["owner_pid"] or 0)
                locked_at = float(row["locked_at"] or 0.0)
                timed_out = locked_at <= 0.0 or (now - locked_at) > stale_busy_sec
                if pid <= 0 or (not _is_pid_alive(pid)) or timed_out:
                    conn.execute(
                        "UPDATE slots SET status='ready', owner_pid=0, locked_at=0.0 WHERE name=? AND status='busy'",
                        (row["name"],),
                    )

            names = [a.name for a in accounts]
            for acc in accounts:
                lanes_json = json.dumps([l.value for l in acc.lanes], ensure_ascii=False)
                sealed_proxy = self._seal_proxy(acc.proxy)
                safe_notes = redact_secrets(acc.notes)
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
                            sealed_proxy,
                            acc.initial_credits,
                            acc.max_credits_per_task,
                            1 if acc.upload_consented else 0,
                            1 if acc.agent_centric_allowed else 0,
                            safe_notes,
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
                            sealed_proxy,
                            acc.max_credits_per_task,
                            1 if acc.upload_consented else 0,
                            1 if acc.agent_centric_allowed else 0,
                            safe_notes,
                            acc.name,
                        ),
                    )
            if names:
                placeholders = ",".join("?" for _ in names)
                conn.execute(f"DELETE FROM slots WHERE name NOT IN ({placeholders})", names)
        return self.list_slots()

    def _row_to_slot(self, r: sqlite3.Row) -> SlotState:
        return SlotState(
            name=r["name"],
            profile=r["profile"],
            lanes=json.loads(r["lanes_json"]),
            proxy=self._unseal_proxy(r["proxy"]),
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
            notes=redact_secrets(r["notes"]) if r["notes"] else "",
            owner_pid=int(r["owner_pid"] or 0),
            locked_at=float(r["locked_at"] or 0.0),
        )

    @staticmethod
    def _row_to_task(r: sqlite3.Row) -> TaskRecord:
        raw_files = json.loads(r["output_files_json"] or "[]")
        return TaskRecord(
            task_id=r["task_id"],
            lane=r["lane"],
            action=r["action"],
            slot_name=r["slot_name"],
            status=r["status"],
            prompt=redact_secrets(r["prompt"]),
            attempts=int(r["attempts"]),
            output_files=[redact_secrets(str(p)) for p in raw_files],
            error=redact_secrets(r["error"]) if r["error"] else None,
            meta=sanitize_meta(json.loads(r["meta_json"] or "{}")),
            created_at=float(r["created_at"]),
            finished_at=r["finished_at"],
        )

    def _recover_expired_cooldowns(self, conn: sqlite3.Connection, now: float) -> None:
        conn.execute(
            """
            UPDATE slots SET status='ready', cooldown_until=0.0, last_error=NULL, owner_pid=0, locked_at=0.0
            WHERE status='cooldown' AND cooldown_until <= ?
            """,
            (now,),
        )

    def list_slots(self) -> list[SlotState]:
        with self._tx(immediate=False) as conn:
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
        """基于 BEGIN IMMEDIATE 事务原子挑号并锁定（含竞争兜底轮循下一候选槽位）。"""
        now = time.time()
        pid = os.getpid()
        excluded = exclude_slots or set()
        with self._tx(immediate=True) as conn:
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

            candidates.sort(key=lambda x: (x.last_used_at, -x.credits_remaining))
            for chosen in candidates:
                res = conn.execute(
                    """
                    UPDATE slots SET status='busy', last_used_at=?, owner_pid=?, locked_at=?
                    WHERE name=? AND status='ready'
                    """,
                    (now, pid, now, chosen.name),
                )
                if res.rowcount == 1:
                    updated = conn.execute("SELECT * FROM slots WHERE name=?", (chosen.name,)).fetchone()
                    return self._row_to_slot(updated) if updated else None
            return None

    def release_success(self, slot_name: str, credits_spent: int = 0, new_credits: int | None = None) -> None:
        with self._tx(immediate=True) as conn:
            if new_credits is not None:
                conn.execute(
                    """
                    UPDATE slots SET status='ready', credits_remaining=?, total_succeeded=total_succeeded+1,
                    last_error=NULL, owner_pid=0, locked_at=0.0 WHERE name=?
                    """,
                    (max(0, new_credits), slot_name),
                )
            else:
                conn.execute(
                    """
                    UPDATE slots SET status='ready',
                    credits_remaining=MAX(0, credits_remaining - ?),
                    total_succeeded=total_succeeded+1,
                    last_error=NULL, owner_pid=0, locked_at=0.0 WHERE name=?
                    """,
                    (max(0, credits_spent), slot_name),
                )

    def release_idle(self, slot_name: str) -> None:
        """非账号侧原因（如参数超预算未扣除积分）时无损释放回 ready。"""
        with self._tx(immediate=True) as conn:
            conn.execute(
                "UPDATE slots SET status='ready', owner_pid=0, locked_at=0.0 WHERE name=? AND status='busy'",
                (slot_name,),
            )

    def mark_cooldown(self, slot_name: str, cooldown_seconds: float, reason: str) -> None:
        until = time.time() + max(5.0, cooldown_seconds)
        safe_reason = redact_secrets(reason)[:400]
        with self._tx(immediate=True) as conn:
            conn.execute(
                """
                UPDATE slots SET status='cooldown', cooldown_until=?, total_failed=total_failed+1,
                last_error=?, owner_pid=0, locked_at=0.0 WHERE name=?
                """,
                (until, safe_reason, slot_name),
            )

    def mark_needs_auth(self, slot_name: str, reason: str) -> None:
        safe_reason = redact_secrets(reason)[:400]
        with self._tx(immediate=True) as conn:
            conn.execute(
                """
                UPDATE slots SET status='needs_auth', cooldown_until=0.0, total_failed=total_failed+1,
                last_error=?, owner_pid=0, locked_at=0.0 WHERE name=?
                """,
                (safe_reason, slot_name),
            )

    def reset_slot(self, slot_name: str, new_credits: int | None = None, upload_consented: bool | None = None) -> SlotState | None:
        """人工点完浏览器弹窗或重新登录后，将熔断账号恢复至池中可用。"""
        with self._tx(immediate=True) as conn:
            row = conn.execute("SELECT * FROM slots WHERE name=?", (slot_name,)).fetchone()
            if not row:
                return None
            sets = ["status='ready'", "cooldown_until=0.0", "last_error=NULL", "owner_pid=0", "locked_at=0.0"]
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
        safe_prompt = redact_secrets(rec.prompt)
        safe_files = [redact_secrets(str(p)) for p in rec.output_files]
        safe_error = redact_secrets(rec.error) if rec.error else None
        safe_meta = sanitize_meta(rec.meta)

        rec.prompt = safe_prompt
        rec.output_files = safe_files
        rec.error = safe_error
        rec.meta = safe_meta

        with self._tx(immediate=True) as conn:
            conn.execute(
                """
                INSERT INTO tasks (
                    task_id, lane, action, slot_name, status, prompt, attempts,
                    output_files_json, error, meta_json, created_at, finished_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(task_id) DO UPDATE SET
                    slot_name=excluded.slot_name,
                    status=excluded.status,
                    prompt=excluded.prompt,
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
                    safe_prompt,
                    rec.attempts,
                    json.dumps(safe_files, ensure_ascii=False),
                    safe_error,
                    json.dumps(safe_meta, ensure_ascii=False),
                    rec.created_at,
                    rec.finished_at,
                ),
            )

    def list_tasks(self, limit: int = 30) -> list[TaskRecord]:
        with self._tx(immediate=False) as conn:
            rows = conn.execute(
                "SELECT * FROM tasks ORDER BY created_at DESC LIMIT ?", (max(1, limit),)
            ).fetchall()
            return [self._row_to_task(r) for r in rows]
