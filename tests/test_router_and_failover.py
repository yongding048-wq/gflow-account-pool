"""测试多账号链路路由、并发隔离互斥与单号熔断自动转移（Failover）。"""

from __future__ import annotations

import threading
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from gflow_pool.api import create_web_app
from gflow_pool.gflow_runner import BudgetRejectedError, RunResult, SlotAuthError, SlotRateLimitError
from gflow_pool.mcp_server import create_mcp_app
from gflow_pool.models import AccountConfig, LaneType, SlotState, SlotStatus
from gflow_pool.router import NoHealthySlotError, PoolRouter
from gflow_pool.store import PoolStore


class FakeExecutor:
    def __init__(self, behavior=None):
        self.behavior = behavior or (lambda slot, action: RunResult(files=[f"out/{slot.name}.mp4"], credits_charged=20))
        self.calls: list[tuple[str, str]] = []

    def run_image(self, slot: SlotState, prompt: str, **kwargs) -> RunResult:
        self.calls.append((slot.name, "image"))
        return self.behavior(slot, "image")

    def run_video(self, slot: SlotState, prompt: str, **kwargs) -> RunResult:
        self.calls.append((slot.name, "video"))
        return self.behavior(slot, "video")

    def run_video_edit(self, slot: SlotState, source: str, prompt: str, **kwargs) -> RunResult:
        self.calls.append((slot.name, "video_edit"))
        return self.behavior(slot, "video_edit")

    def probe_credits(self, slot: SlotState) -> int | None:
        return slot.credits_remaining


def _sample_accounts() -> list[AccountConfig]:
    return [
        AccountConfig(
            name="img-only-1",
            profile="p_img1",
            lanes=[LaneType.IMAGE_DIRECT],
            initial_credits=500,
            upload_consented=False,
        ),
        AccountConfig(
            name="vid-1",
            profile="p_vid1",
            lanes=[LaneType.IMAGE_DIRECT, LaneType.VIDEO_GEN],
            initial_credits=16000,
            upload_consented=False,
        ),
        AccountConfig(
            name="vid-2",
            profile="p_vid2",
            lanes=[LaneType.VIDEO_GEN, LaneType.VIDEO_EDIT_VIP],
            initial_credits=12000,
            upload_consented=True,
        ),
        AccountConfig(
            name="vip-no-consent",
            profile="p_vip_noconsent",
            lanes=[LaneType.VIDEO_EDIT_VIP],
            initial_credits=15000,
            upload_consented=False,
        ),
    ]


def test_lane_isolation_and_consent_gate(tmp_path: Path):
    store = PoolStore(tmp_path / "pool.db")
    store.sync_accounts(_sample_accounts())
    ex = FakeExecutor()
    router = PoolRouter(store, ex)

    # video_edit 必须只派给既包含 video_edit_vip 且 upload_consented=True 的 vid-2
    rec = router.dispatch(
        lane=LaneType.VIDEO_EDIT_VIP,
        action="video_edit",
        prompt="swap shoe",
        min_credits=100,
        require_upload_consent=True,
        fn=lambda slot: ex.run_video_edit(slot, "in.mp4", "swap shoe"),
    )
    assert rec.status == "succeeded"
    assert rec.slot_name == "vid-2"
    slots = {s.name: s for s in store.list_slots()}
    assert slots["vid-2"].credits_remaining == 11980


def test_single_slot_circuit_breaker_and_failover(tmp_path: Path):
    store = PoolStore(tmp_path / "pool.db")
    store.sync_accounts(_sample_accounts())

    def flaky(slot: SlotState, action: str) -> RunResult:
        if slot.name == "vid-1":
            raise SlotRateLimitError("429 Too Many Requests")
        return RunResult(files=["out/ok_from_vid2.mp4"], credits_charged=30)

    ex = FakeExecutor(behavior=flaky)
    router = PoolRouter(store, ex, cooldown_sec=120.0, max_failover_attempts=3)

    rec = router.dispatch(
        lane=LaneType.VIDEO_GEN,
        action="video_t2v",
        prompt="generate shoe commercial",
        min_credits=50,
        require_upload_consent=False,
        fn=lambda slot: ex.run_video(slot, "generate shoe commercial"),
    )
    assert rec.status == "succeeded"
    assert rec.slot_name == "vid-2"
    assert rec.attempts == 2

    slots = {s.name: s for s in store.list_slots()}
    assert slots["vid-1"].status == SlotStatus.COOLDOWN
    assert slots["vid-2"].status == SlotStatus.READY


def test_auth_error_quarantines_slot_without_killing_other_slots(tmp_path: Path):
    store = PoolStore(tmp_path / "pool.db")
    store.sync_accounts(_sample_accounts())

    def need_consent(slot: SlotState, action: str) -> RunResult:
        if slot.name == "vid-1":
            raise SlotAuthError("exit 46 upload consent")
        return RunResult(files=["out/vid2.mp4"], credits_charged=10)

    ex = FakeExecutor(behavior=need_consent)
    router = PoolRouter(store, ex)

    rec = router.dispatch(
        lane=LaneType.VIDEO_GEN,
        action="video_r2v",
        prompt="r2v shoe",
        min_credits=20,
        require_upload_consent=False,
        fn=lambda slot: ex.run_video(slot, "r2v shoe"),
    )
    assert rec.slot_name == "vid-2"
    slots = {s.name: s for s in store.list_slots()}
    assert slots["vid-1"].status == SlotStatus.NEEDS_AUTH

    # 人工点完弹窗后恢复槽位
    restored = store.reset_slot("vid-1", new_credits=9000)
    assert restored is not None
    assert restored.status == SlotStatus.READY
    assert restored.credits_remaining == 9000


def test_budget_rejected_does_not_burn_other_slots(tmp_path: Path):
    store = PoolStore(tmp_path / "pool.db")
    store.sync_accounts(_sample_accounts())

    def over_budget(slot: SlotState, action: str) -> RunResult:
        raise BudgetRejectedError("exit 45 quote=220 > max=100")

    ex = FakeExecutor(behavior=over_budget)
    router = PoolRouter(store, ex)

    with pytest.raises(BudgetRejectedError):
        router.dispatch(
            lane=LaneType.VIDEO_GEN,
            action="video_t2v",
            prompt="high cost video",
            min_credits=50,
            require_upload_consent=False,
            fn=lambda slot: ex.run_video(slot, "high cost video"),
        )
    # 两个 video_gen 槽位应均保持健康，未被错误冷却
    slots = {s.name: s for s in store.list_slots()}
    assert slots["vid-1"].status == SlotStatus.READY
    assert slots["vid-2"].status == SlotStatus.READY


def test_concurrent_dispatch_never_shares_same_profile_lock(tmp_path: Path):
    store = PoolStore(tmp_path / "pool.db")
    store.sync_accounts(_sample_accounts())

    barrier = threading.Barrier(2, timeout=5)
    active_profiles: list[str] = []

    def slow_exec(slot: SlotState, action: str) -> RunResult:
        active_profiles.append(slot.profile)
        barrier.wait()  # 强制要求同一时刻真有两个不同 profile 在并行执行
        return RunResult(files=[f"{slot.profile}.png"], credits_charged=0)

    ex = FakeExecutor(behavior=slow_exec)
    router = PoolRouter(store, ex)
    results: list[str] = []

    def worker():
        r = router.dispatch(
            lane=LaneType.IMAGE_DIRECT,
            action="image_generate",
            prompt="white label shoe",
            min_credits=0,
            require_upload_consent=False,
            fn=lambda s: ex.run_image(s, "white label shoe"),
        )
        results.append(r.slot_name or "")

    t1 = threading.Thread(target=worker)
    t2 = threading.Thread(target=worker)
    t1.start()
    t2.start()
    t1.join(timeout=8)
    t2.join(timeout=8)

    assert len(results) == 2
    assert set(results) == {"vid-1", "img-only-1"}
    assert len(set(active_profiles)) == 2


def test_web_api_and_mcp_registration(tmp_path: Path):
    store = PoolStore(tmp_path / "pool.db")
    store.sync_accounts(_sample_accounts())
    ex = FakeExecutor()
    router = PoolRouter(store, ex)

    app = create_web_app(
        config_path="config/accounts.example.json",
        db_path=tmp_path / "pool.db",
        store=store,
        router=router,
    )
    client = TestClient(app)

    r_html = client.get("/")
    assert r_html.status_code == 200
    assert "Google Flow" in r_html.text

    r_sim = client.post("/api/pool/simulate-failover")
    assert r_sim.status_code == 200
    assert r_sim.json()["ok"] is True

    r_st = client.get("/api/pool/status")
    assert r_st.status_code == 200
    assert r_st.json()["total_slots"] == 4

    import anyio
    mcp = create_mcp_app(store=store, router=router)
    tool_names = {t.name for t in anyio.run(mcp.list_tools)}
    assert {
        "pool_status",
        "pool_generate_image",
        "pool_generate_video",
        "pool_edit_video",
        "pool_reset_slot",
        "agent_compose_split_compare",
        "agent_assemble_video",
    }.issubset(tool_names)
