"""FastAPI HTTP 服务层：提供可视化 Bento 看板、人工恢复接口与挂载标准 Streamable HTTP MCP。"""

from __future__ import annotations

import time
import uuid
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse
from pydantic import BaseModel

from .models import LaneType, TaskRecord
from .mcp_server import build_default_runtime, create_mcp_app
from .router import PoolRouter
from .store import PoolStore
from .web_ui import DASHBOARD_HTML


class ResetSlotBody(BaseModel):
    new_credits: int | None = None
    upload_consented: bool | None = None


def create_web_app(
    config_path: str | Path = "config/accounts.example.json",
    db_path: str | Path = "pool_state.db",
    mcp_host: str = "127.0.0.1",
    mcp_port: int = 8770,
    store: PoolStore | None = None,
    router: PoolRouter | None = None,
) -> FastAPI:
    if store is None or router is None:
        store, router = build_default_runtime(config_path=config_path, db_path=db_path)

    mcp = create_mcp_app(store=store, router=router)
    app = FastAPI(title="gflow-account-pool", version="0.1.0")

    @app.get("/", response_class=HTMLResponse)
    def index():
        return DASHBOARD_HTML

    @app.get("/api/pool/status")
    def get_status():
        slots = [s.to_public_dict() for s in store.list_slots()]
        tasks = [t.to_public_dict() for t in store.list_tasks(limit=25)]
        return {
            "total_slots": len(slots),
            "ready_slots": sum(1 for s in slots if s["status"] == "ready"),
            "slots": slots,
            "recent_tasks": tasks,
        }

    @app.get("/api/mcp-config")
    def get_mcp_config():
        return {
            "mcpServers": {
                "gflow-account-pool": {
                    "command": "gflow-pool",
                    "args": [
                        "mcp",
                        "--transport",
                        "stdio",
                        "--config",
                        "config/accounts.local.json",
                    ],
                }
            }
        }

    @app.post("/api/slots/{slot_name}/reset")
    def reset_slot(slot_name: str, body: ResetSlotBody | None = None):
        b = body or ResetSlotBody()
        updated = store.reset_slot(
            slot_name=slot_name,
            new_credits=b.new_credits,
            upload_consented=b.upload_consented,
        )
        if not updated:
            raise HTTPException(status_code=404, detail=f"未找到账号槽位: {slot_name}")
        return {"ok": True, "slot": updated.to_public_dict()}

    @app.post("/api/pool/simulate-failover")
    def simulate_failover():
        """在不消耗 Google Flow 真实积分的前提下，向开发者现场演示单号熔断与无缝接力过程。"""
        slots = store.list_slots()
        vid_slots = [s for s in slots if LaneType.VIDEO_GEN.value in s.lanes]
        if len(vid_slots) < 2:
            return {"ok": False, "message": "需要至少 2 个带 video_gen 链路的账号槽位才可演示容灾转移"}

        first, second = vid_slots[0], vid_slots[1]
        store.mark_cooldown(first.name, 45.0, "模拟 429 限流/验证，已触发单号熔断")
        rec = TaskRecord(
            task_id=f"demo_{uuid.uuid4().hex[:8]}",
            lane=LaneType.VIDEO_GEN.value,
            action="video_t2v (failover_demo)",
            slot_name=second.name,
            status="succeeded",
            prompt="Google Flow 多账号故障切换演练：自动绕过冷却槽位继续出片",
            attempts=2,
            output_files=["outputs/demo_failover_ok.mp4"],
            meta={
                "attempt_history": [
                    {"attempt": 1, "slot": first.name, "result": "cooldown: 429_rate_limit"},
                    {"attempt": 2, "slot": second.name, "result": "succeeded"},
                ]
            },
            created_at=time.time(),
            finished_at=time.time(),
        )
        store.save_task(rec)
        return {
            "ok": True,
            "message": f"已将 [{first.name}] 熔断冷却，任务毫秒自动切换至 [{second.name}] 成功出片！",
            "task": rec.to_public_dict(),
        }

    app.state.pool_mcp = mcp
    app.state.pool_store = store
    app.state.pool_router = router
    return app
