"""统一命令行入口：支持 Web 控制台、MCP Server（stdio / streamable-http）及环境体检 doctor。"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import uvicorn

from .api import create_web_app
from .editor_tools import resolve_ffmpeg
from .gflow_runner import resolve_gflow_bin
from .mcp_server import build_default_runtime, create_mcp_app


def resolve_config_path(explicit: str | None) -> Path:
    if explicit:
        return Path(explicit)
    local_cfg = Path("config/accounts.local.json")
    if local_cfg.exists():
        return local_cfg
    return Path("config/accounts.example.json")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="gflow-pool",
        description="Google Flow 多账号池化路由与 AI Agent 自动剪辑 MCP 服务",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_serve = sub.add_parser("serve", help="启动 Web 可视化调度看板与管理接口")
    p_serve.add_argument("--config", default=None, help="账号池 JSON 配置文件路径")
    p_serve.add_argument("--db", default="pool_state.db", help="SQLite 状态数据库路径")
    p_serve.add_argument("--host", default="127.0.0.1")
    p_serve.add_argument("--port", type=int, default=8780)

    p_mcp = sub.add_parser("mcp", help="启动供 Antigravity / Claude Code / Cursor 连接的标准 MCP 服务")
    p_mcp.add_argument("--config", default=None, help="账号池 JSON 配置文件路径")
    p_mcp.add_argument("--db", default="pool_state.db", help="SQLite 状态数据库路径")
    p_mcp.add_argument("--transport", choices=["stdio", "streamable-http"], default="stdio")
    p_mcp.add_argument("--host", default="127.0.0.1")
    p_mcp.add_argument("--port", type=int, default=8770)

    p_doc = sub.add_parser("doctor", help="检查本机 gflow CLI 与 ffmpeg 自动剪辑二进制就绪状态")
    p_doc.add_argument("--config", default=None)

    args = parser.parse_args(argv)
    cfg_path = resolve_config_path(args.config)

    if args.cmd == "doctor":
        gflow_path = resolve_gflow_bin()
        try:
            ff_path = resolve_ffmpeg()
        except Exception as exc:
            ff_path = f"MISSING ({exc})"
        print(
            json.dumps(
                {
                    "config_path": str(cfg_path),
                    "config_exists": cfg_path.exists(),
                    "gflow_bin": gflow_path,
                    "ffmpeg_bin": ff_path,
                },
                ensure_ascii=False,
                indent=2,
            )
        )
        return 0

    if args.cmd == "serve":
        app = create_web_app(config_path=cfg_path, db_path=args.db)
        uvicorn.run(app, host=args.host, port=args.port)
        return 0

    if args.cmd == "mcp":
        store, router = build_default_runtime(config_path=cfg_path, db_path=args.db)
        mcp = create_mcp_app(store=store, router=router)
        if args.transport == "streamable-http":
            mcp.run(transport="streamable-http", host=args.host, port=args.port)
        else:
            mcp.run(transport="stdio")
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
