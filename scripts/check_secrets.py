#!/usr/bin/env python3
"""零外部依赖防泄露扫描脚本：检查 Git 已跟踪文件与暂存区是否存在账号/Cookie/代理口令/本地路径泄露。"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from gflow_pool.privacy import scan_repo_secrets  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="扫描 Git 已跟踪文件与暂存区中的登录态、Cookie、代理账密与本机路径泄露风险"
    )
    parser.add_argument(
        "--root",
        default=str(REPO_ROOT),
        help="仓库根目录（默认为脚本所在仓库根目录）",
    )
    parser.add_argument(
        "--staged",
        action="store_true",
        help="仅扫描 Git 暂存区对象内容（git show :<file>），防止暂存区含秘钥而工作区回改绕过",
    )
    parser.add_argument(
        "files",
        nargs="*",
        help="可选：仅扫描指定文件列表（若文件在 Git 暂存区则同步扫暂存索引对象）",
    )
    args = parser.parse_args(argv)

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
        print(
            f"隐私自检失败：已扫描 {scanned} 项，拦截 {len(findings)} 处疑似敏感泄露！",
            file=sys.stderr,
        )
        return 1

    print(f"隐私自检通过：已扫描 {scanned} 项，未发现账号/Cookie/代理口令或本地家目录路径泄露。")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
