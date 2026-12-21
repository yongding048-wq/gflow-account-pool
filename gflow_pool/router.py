"""Google Flow 多账号池分流路由器 + 单号熔断自动故障转移（Failover）核心逻辑。"""

from __future__ import annotations

import time
import uuid
from typing import Callable

from .gflow_runner import (
    BudgetRejectedError,
    GflowExecutor,
    RunResult,
    SlotAuthError,
    SlotRateLimitError,
)
from .models import LaneType, SlotState, TaskRecord
from .privacy import redact_secrets
from .store import PoolStore


class NoHealthySlotError(RuntimeError):
    """指定链路当前无健康空闲槽位可用。"""


class PoolRouter:
    """负责根据链路类型、额度门槛挑号派单，并在单号异常时自动切换下一健康号重试。"""

    def __init__(
        self,
        store: PoolStore,
        executor: GflowExecutor,
        cooldown_sec: float = 300.0,
        max_failover_attempts: int = 3,
    ):
        self.store = store
        self.executor = executor
        self.cooldown_sec = cooldown_sec
        self.max_failover_attempts = max(1, max_failover_attempts)

    def dispatch(
        self,
        lane: LaneType,
        action: str,
        prompt: str,
        min_credits: int,
        require_upload_consent: bool,
        fn: Callable[[SlotState], RunResult],
    ) -> TaskRecord:
        task_id = f"gf_{uuid.uuid4().hex[:12]}"
        rec = TaskRecord(
            task_id=task_id,
            lane=lane.value,
            action=action,
            status="queued",
            prompt=redact_secrets(prompt[:300]),
            attempts=0,
            created_at=time.time(),
        )
        self.store.save_task(rec)

        tried: set[str] = set()
        last_err: str = ""

        for attempt in range(1, self.max_failover_attempts + 1):
            slot = self.store.acquire_slot(
                lane=lane,
                min_credits=min_credits,
                require_upload_consent=require_upload_consent,
                exclude_slots=tried,
            )
            if slot is None:
                if attempt == 1:
                    msg = f"链路 [{lane.value}] 当前无健康空闲 Google Flow 账号（请检查积分、授权或冷却状态）"
                else:
                    msg = f"链路 [{lane.value}] 可用健康账号已全部尝试仍失败；最后报错: {last_err}"
                safe_msg = redact_secrets(msg)
                rec.status = "failed"
                rec.error = safe_msg
                rec.finished_at = time.time()
                self.store.save_task(rec)
                raise NoHealthySlotError(safe_msg) from None

            tried.add(slot.name)
            rec.slot_name = slot.name
            rec.status = "running"
            rec.attempts = attempt
            rec.meta.setdefault("attempt_history", []).append(
                {"attempt": attempt, "slot": slot.name, "profile": slot.profile}
            )
            self.store.save_task(rec)

            try:
                result = fn(slot)
                self.store.release_success(slot.name, credits_spent=result.credits_charged)
                rec.status = "succeeded"
                rec.output_files = result.files
                rec.meta["credits_charged"] = result.credits_charged
                rec.finished_at = time.time()
                self.store.save_task(rec)
                return rec

            except BudgetRejectedError as exc:
                self.store.release_idle(slot.name)
                safe_err = redact_secrets(str(exc))
                rec.status = "failed"
                rec.error = safe_err
                rec.finished_at = time.time()
                self.store.save_task(rec)
                raise BudgetRejectedError(safe_err) from None

            except SlotAuthError as exc:
                last_err = redact_secrets(str(exc))
                self.store.mark_needs_auth(slot.name, last_err)
                rec.meta["attempt_history"][-1]["result"] = f"needs_auth: {last_err[:120]}"

            except SlotRateLimitError as exc:
                last_err = redact_secrets(str(exc))
                self.store.mark_cooldown(slot.name, self.cooldown_sec, last_err)
                rec.meta["attempt_history"][-1]["result"] = f"cooldown: {last_err[:120]}"

            except Exception as exc:
                last_err = redact_secrets(str(exc))
                self.store.mark_cooldown(slot.name, min(60.0, self.cooldown_sec), last_err)
                rec.meta["attempt_history"][-1]["result"] = f"error: {last_err[:120]}"

        rec.status = "failed"
        rec.error = redact_secrets(f"连续换号重试 {self.max_failover_attempts} 次均失败: {last_err}")
        rec.finished_at = time.time()
        self.store.save_task(rec)
        raise RuntimeError(rec.error) from None
