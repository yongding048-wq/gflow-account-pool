"""FastAPI HTTP 服务层：提供可视化 Bento 看板、同源/Token 防护管理接口与支持多团队局域网联机的 /mcp 服务。"""

from __future__ import annotations

import os
import re
import secrets
import time
import uuid
from contextlib import asynccontextmanager
from pathlib import Path
from urllib.parse import urlsplit

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse
from mcp.server.transport_security import TransportSecuritySettings
from pydantic import BaseModel

from .mcp_server import build_default_runtime, create_mcp_app
from .models import LaneType, TaskRecord
from .privacy import redact_secrets
from .router import PoolRouter
from .store import PoolStore
from .web_ui import DASHBOARD_HTML

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1", "[::1]"})
_SAFE_HOST_RE = re.compile(r"^(?:[A-Za-z0-9.\-]+|\[[0-9A-Fa-f:]+\])(?::\d{1,5})?$")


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


def _split_host_only(host_header: str) -> str:
    h = host_header.strip().lower()
    if h.startswith("[") and "]" in h:
        return h[: h.index("]") + 1]
    return h.split(":", 1)[0]


def _build_security_policy(effective_host: str) -> tuple[set[str] | None, TransportSecuritySettings]:
    """根据绑定地址与 ``GFLOW_POOL_ALLOWED_HOSTS`` 构建 Host 白名单与 MCP 传输安全配置。"""
    env_raw = (os.environ.get("GFLOW_POOL_ALLOWED_HOSTS") or "").strip()
    env_hosts = [item.strip().lower() for item in env_raw.split(",") if item.strip()]
    norm_bind = effective_host.strip().lower()

    def _make_ts(hosts: set[str]) -> TransportSecuritySettings:
        ts_hosts: list[str] = []
        ts_origins: list[str] = []
        for h in sorted(hosts):
            clean = h.strip("[]") if h.startswith("[") and "]" not in h else h
            if ":" in clean and not (clean.startswith("[") and clean.endswith("]")):
                ts_hosts.append(clean)
                ts_origins.extend([f"http://{clean}", f"https://{clean}"])
            else:
                ts_hosts.extend([clean, f"{clean}:*"])
                ts_origins.extend([f"http://{clean}", f"http://{clean}:*", f"https://{clean}", f"https://{clean}:*"])
        return TransportSecuritySettings(
            enable_dns_rebinding_protection=True,
            allowed_hosts=ts_hosts,
            allowed_origins=ts_origins,
        )

    base_hosts = {"127.0.0.1", "localhost", "[::1]", "testserver"}
    if env_hosts:
        allowed = set(base_hosts)
        for h in env_hosts:
            allowed.add(_split_host_only(h))
            allowed.add(h)
        if norm_bind not in {"0.0.0.0", "::"}:
            allowed.add(_split_host_only(norm_bind))
        return allowed, _make_ts(allowed)

    if norm_bind in _LOOPBACK_HOSTS:
        return set(base_hosts), _make_ts(base_hosts)

    if norm_bind in {"0.0.0.0", "::"}:
        # 局域网通配监听：允许任意合法单播 Host，由外层策略统一强制 Origin/Referer 同源与可选 Token 鉴权
        return None, TransportSecuritySettings(enable_dns_rebinding_protection=False)

    # 显式非回环单一绑定地址（例如 --host 192.168.1.50）
    allowed = set(base_hosts) | {_split_host_only(norm_bind)}
    return allowed, _make_ts(allowed)


def _check_request_security(
    request: Request,
    allowed_hosts: set[str] | None,
    require_token: bool = True,
) -> tuple[int, str] | None:
    """校验可选 Bearer Token、Host 白名单及同源 Origin/Referer 防 CSRF。返回 ``None`` 表示放行。"""
    if require_token:
        expected_token = (os.environ.get("GFLOW_POOL_API_TOKEN") or "").strip()
        if expected_token:
            provided = _extract_bearer_token(request)
            if not provided or not secrets.compare_digest(provided, expected_token):
                return 401, "未授权：缺少或无效的 Bearer Token"

    sec_fetch_site = (request.headers.get("sec-fetch-site") or "").strip().lower()
    if sec_fetch_site == "cross-site":
        return 403, "禁止跨站请求访问写接口"

    host_header = (request.headers.get("host") or "").strip().lower()
    host_only = _split_host_only(host_header)
    if host_header and not _SAFE_HOST_RE.match(host_header):
        return 403, "非法 Host 请求头格式"

    if allowed_hosts is not None and host_only:
        if host_only not in allowed_hosts and host_header not in allowed_hosts:
            return 403, f"非法 Host 请求头: {host_only}"

    origin = (request.headers.get("origin") or "").strip()
    if origin:
        if origin.lower() == "null":
            return 403, "禁止空 Origin 跨站请求"
        orig_netloc = urlsplit(origin).netloc.lower()
        if orig_netloc != host_header:
            return 403, "禁止跨站 Origin 访问写接口"

    referer = (request.headers.get("referer") or "").strip()
    if not origin and referer:
        ref_netloc = urlsplit(referer).netloc.lower()
        if ref_netloc and ref_netloc != host_header:
            return 403, "禁止跨站 Referer 访问写接口"

    return None


def create_web_app(
    config_path: str | Path = "config/accounts.example.json",
    db_path: str | Path = "pool_state.db",
    mcp_host: str = "127.0.0.1",
    mcp_port: int = 8770,
    store: PoolStore | None = None,
    router: PoolRouter | None = None,
    bind_host: str | None = None,
    bind_port: int | None = None,
) -> FastAPI:
    if store is None or router is None:
        store, router = build_default_runtime(config_path=config_path, db_path=db_path)

    effective_host = (bind_host if bind_host is not None else mcp_host).strip()
    _effective_port = bind_port if bind_port is not None else mcp_port
    allowed_hosts, transport_security = _build_security_policy(effective_host)

    mcp = create_mcp_app(store=store, router=router)
    mcp_http_app = mcp.streamable_http_app(
        streamable_http_path="/mcp",
        host=effective_host,
        transport_security=transport_security,
    )

    def verify_write_request(request: Request) -> None:
        err = _check_request_security(request, allowed_hosts, require_token=True)
        if err is not None:
            raise HTTPException(status_code=err[0], detail=err[1])

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        async with mcp.session_manager.run():
            yield

    app = FastAPI(title="gflow-account-pool", version="0.1.0", lifespan=lifespan)

    @app.middleware("http")
    async def _mcp_security_guard(request: Request, call_next):
        if request.url.path.startswith("/mcp"):
            err = _check_request_security(request, allowed_hosts, require_token=True)
            if err is not None:
                return JSONResponse(status_code=err[0], content={"detail": err[1]})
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
            raise HTTPException(
                status_code=404,
                detail=redact_secrets(f"未找到账号槽位: {slot_name}"),
            )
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
