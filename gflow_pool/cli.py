"""统一命令行入口：支持 Web 控制台、MCP Server（stdio / streamable-http）及环境体检 doctor。"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import uvicorn

from .api import create_web_app
from .editor_tools import resolve_ffmpeg
from .gflow_runner import resolve_gflow_bin
from .mcp_server import build_default_runtime, create_mcp_app
from .privacy import redact_secrets, scan_repo_secrets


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
    p_doc.add_argument(
        "--show-raw-paths",
        action="store_true",
        help="显式输出未脱敏的原始本机配置与二进制路径（默认将用户家目录脱敏为 ~）",
    )

    p_sec = sub.add_parser("check-secrets", help="扫描仓库已跟踪文件与暂存区是否存在登录态/账号/路径泄露")
    p_sec.add_argument("--root", default=".", help="待检查仓库根目录")
    p_sec.add_argument("--staged", action="store_true", help="仅扫描 Git 暂存区索引对象内容")
    p_sec.add_argument("files", nargs="*", help="可选：仅检查指定文件列表")

    args = parser.parse_args(argv)
    if args.cmd == "check-secrets":
        explicit = args.files if args.files else None
        scanned, findings = scan_repo_secrets(
            repo_root=args.root,
            explicit_files=explicit,
            staged_only=args.staged,
        )
        if findings:
            for item in findings:
                loc = f"{item.path}:{item.line}" if item.line else item.path
                print(f"[BLOCKED] {loc} [{item.rule}] {item.detail}", file=sys.stderr)
            print(f"隐私自检拦截：已扫描 {scanned} 项，发现 {len(findings)} 处疑似敏感信息！", file=sys.stderr)
            return 1
        print(f"隐私自检通过：已扫描 {scanned} 项，未发现账号/Cookie/代理口令或本机路径泄露。")
        return 0

    cfg_path = resolve_config_path(args.config)

    if args.cmd == "doctor":
        gflow_path = resolve_gflow_bin()
        try:
            ff_path = resolve_ffmpeg()
        except Exception as exc:
            ff_path = f"MISSING ({exc})"
        out_cfg = str(cfg_path) if args.show_raw_paths else redact_secrets(str(cfg_path))
        out_gflow = str(gflow_path) if args.show_raw_paths else redact_secrets(str(gflow_path))
        out_ff = str(ff_path) if args.show_raw_paths else redact_secrets(str(ff_path))
        print(
            json.dumps(
                {
                    "config_path": out_cfg,
                    "config_exists": cfg_path.exists(),
                    "gflow_bin": out_gflow,
                    "ffmpeg_bin": out_ff,
                },
                ensure_ascii=False,
                indent=2,
            )
        )
        return 0

    if args.cmd == "serve":
        app = create_web_app(
            config_path=cfg_path,
            db_path=args.db,
            bind_host=args.host,
            bind_port=args.port,
        )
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
