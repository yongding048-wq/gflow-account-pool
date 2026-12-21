"""FastAPI HTTP 服务层：提供可视化 Bento 看板、同源/Token 防护管理接口与真实挂载的 Streamable HTTP MCP。"""

from __future__ import annotations

import os
import secrets
import time
import uuid
from contextlib import asynccontextmanager
from pathlib import Path
from urllib.parse import urlsplit

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel

from .mcp_server import build_default_runtime, create_mcp_app
from .models import LaneType, TaskRecord
from .router import PoolRouter
from .store import PoolStore
from .web_ui import DASHBOARD_HTML


class ResetSlotBody(BaseModel):
    new_credits: int | None = None
    upload_consented: bool | None = None


def _extract_bearer_token(request: Request) -> str:
    auth = (request.headers.get("authorization") or "").strip()
    if not auth:
        return ""
    parts = auth.split(None, 1)
    if len(parts) == 2 and parts[0].lower() == "bearer":
        return parts[1].strip()
    return ""


def _check_write_security(request: Request, allowed_hosts: set[str]) -> None:
    """对写操作与可选受保护端点执行 Bearer Token 鉴权（若配置）及同源 Origin/Host 防 CSRF 校验。"""
    expected_token = (os.environ.get("GFLOW_POOL_API_TOKEN") or "").strip()
    if expected_token:
        provided = _extract_bearer_token(request)
        if not provided or not secrets.compare_digest(provided, expected_token):
            raise HTTPException(status_code=401, detail="未授权：缺少或无效的 Bearer Token")

    sec_fetch_site = (request.headers.get("sec-fetch-site") or "").strip().lower()
    if sec_fetch_site == "cross-site":
        raise HTTPException(status_code=403, detail="禁止跨站请求访问写接口")

    host_header = (request.headers.get("host") or "").strip().lower()
    host_only = host_header.split(":", 1)[0]
    if host_only.startswith("[") and "]" in host_header:
        host_only = host_header[: host_header.index("]") + 1]

    if host_only and host_only not in allowed_hosts:
        raise HTTPException(status_code=403, detail=f"非法 Host 请求头: {host_only}")

    origin = (request.headers.get("origin") or "").strip()
    if origin:
        if origin.lower() == "null":
            raise HTTPException(status_code=403, detail="禁止空 Origin 跨站请求")
        orig_netloc = urlsplit(origin).netloc.lower()
        if orig_netloc != host_header:
            raise HTTPException(status_code=403, detail="禁止跨站 Origin 访问写接口")

    referer = (request.headers.get("referer") or "").strip()
    if not origin and referer:
        ref_netloc = urlsplit(referer).netloc.lower()
        if ref_netloc and ref_netloc != host_header:
            raise HTTPException(status_code=403, detail="禁止跨站 Referer 访问写接口")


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
    mcp_http_app = mcp.streamable_http_app(streamable_http_path="/mcp", host=mcp_host)

    allowed_hosts = {"127.0.0.1", "localhost", "[::1]", "testserver", mcp_host.lower()}

    def verify_write_request(request: Request) -> None:
        _check_write_security(request, allowed_hosts)

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        async with mcp.session_manager.run():
            yield

    app = FastAPI(title="gflow-account-pool", version="0.1.0", lifespan=lifespan)

    @app.middleware("http")
    async def _optional_mcp_token_guard(request: Request, call_next):
        expected_token = (os.environ.get("GFLOW_POOL_API_TOKEN") or "").strip()
        if expected_token and request.url.path.startswith("/mcp"):
            provided = _extract_bearer_token(request)
            if not provided or not secrets.compare_digest(provided, expected_token):
                return JSONResponse(status_code=401, content={"detail": "未授权：访问 /mcp 需要有效 Bearer Token"})
        return await call_next(request)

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

    @app.post("/api/slots/{slot_name}/reset", dependencies=[Depends(verify_write_request)])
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

    @app.post("/api/pool/simulate-failover", dependencies=[Depends(verify_write_request)])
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

    # 真实挂载标准 MCP Streamable HTTP 端点 (/mcp)
    for route in mcp_http_app.routes:
        app.router.routes.append(route)

    app.state.pool_mcp = mcp
    app.state.pool_store = store
    app.state.pool_router = router
    return app
