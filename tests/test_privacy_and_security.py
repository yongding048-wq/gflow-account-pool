"""全链路安全与隐私防泄露回归测试（代理掩码、错误脱敏、XSS 防护、临时目录清理与敏感信息拦截）。"""

from __future__ import annotations

import json
import logging
import os
import re
import sqlite3
import subprocess
import sys
from pathlib import Path

import anyio
import pytest
from fastapi.testclient import TestClient

from gflow_pool.api import create_web_app
from gflow_pool.cli import main as cli_main
from gflow_pool.gflow_runner import (
    BudgetRejectedError,
    RunResult,
    SlotAuthError,
    SlotRateLimitError,
    SubprocessGflowExecutor,
)
from gflow_pool.mcp_server import create_mcp_app
from gflow_pool.models import AccountConfig, LaneType, SlotState, SlotStatus
from gflow_pool.privacy import mask_proxy_url, redact_secrets
from gflow_pool.router import PoolRouter
from gflow_pool.store import PoolStore
from gflow_pool.web_ui import DASHBOARD_HTML


def _sample_secret_proxy() -> str:
    return "socks5://" + "demoUser" + ":" + "p@ssSecret99" + "@10.20.30.40:1080"


def _sample_secret_blob() -> str:
    email = "alice.private" + "@" + "gmail." + "com"
    safe_email_1 = "tester@example.com"
    safe_email_2 = "12345+bot@users.noreply.github.com"
    win_path = "C:\\" + "Users\\" + "AlicePrivate\\AppData\\Local\\gflow"
    linux_path = "/home/" + "bob_dev/.config/gflow"
    mac_path = "/Users/" + "carol_admin/Library"
    bearer = "Bear" + "er " + "ya29." + "fakeOAuthTokenValue123456"
    cookie_hdr = "Cook" + "ie" + ": __Secure-1PSID=super_secret_cookie_val; SID=xyz"
    set_cookie_hdr = "Set-" + "Cook" + "ie" + ": SID=another_secret; HttpOnly"
    auth_hdr = "Authoriz" + "ation" + ": Basic ZGVtbzpzZWNyZXQ="
    url_cred = "https://" + "u1:s3cr3tPass" + "@proxy.internal:8443/v1"
    return (
        f"proxy={url_cred} | {bearer} | {cookie_hdr}\n"
        f"{set_cookie_hdr}\n{auth_hdr}\n"
        f"owner={email} safe1={safe_email_1} safe2={safe_email_2}\n"
        f"paths={win_path} ; {linux_path} ; {mac_path}"
    )


def test_mask_proxy_url_and_slot_env_isolation():
    assert mask_proxy_url("") == ""
    assert mask_proxy_url(None) == ""
    assert mask_proxy_url("http://127.0.0.1:17890") == "http://127.0.0.1:17890"
    assert mask_proxy_url("socks5://127.0.0.1:1080") == "socks5://127.0.0.1:1080"

    raw_http = "http://" + "u_name:mySecret!" + "@proxy.example.net:8888"
    assert mask_proxy_url(raw_http) == "http://***:***@proxy.example.net:8888"

    raw_socks = _sample_secret_proxy()
    assert mask_proxy_url(raw_socks) == "socks5://***:***@10.20.30.40:1080"

    raw_user_only = "https://" + "onlyuser" + "@proxy.example.net:8443/relay"
    assert mask_proxy_url(raw_user_only) == "https://***:***@proxy.example.net:8443/relay"

    slot = SlotState(
        name="slot-proxy-1",
        profile="p_proxy",
        lanes=[LaneType.VIDEO_GEN.value],
        proxy=raw_socks,
        last_error=f"failed via {raw_socks} for C:\\" + "Users\\" + "AlicePrivate\\x",
        notes="contact: " + "alice.private" + "@" + "gmail." + "com",
    )
    pub = slot.to_public_dict()
    assert pub["proxy"] == "socks5://***:***@10.20.30.40:1080"
    assert "p@ssSecret99" not in json.dumps(pub)
    assert "AlicePrivate" not in json.dumps(pub)
    assert "gmail." not in json.dumps(pub)

    # 真实代理配置仅允许在拉起隔离 gflow-cli 子进程环境变量时读取
    env = SubprocessGflowExecutor._build_env(slot)
    assert env["GFLOW_CLI_BROWSER_PROXY"] == raw_socks


def test_redact_secrets_full_coverage_and_idempotency():
    raw = _sample_secret_blob()
    cleaned = redact_secrets(raw)

    assert "s3cr3tPass" not in cleaned
    assert "fakeOAuthTokenValue123456" not in cleaned
    assert "super_secret_cookie_val" not in cleaned
    assert "another_secret" not in cleaned
    assert "ZGVtbzpzZWNyZXQ=" not in cleaned
    assert "alice.private" not in cleaned
    assert "AlicePrivate" not in cleaned
    assert "bob_dev" not in cleaned
    assert "carol_admin" not in cleaned

    assert "https://***:***@proxy.internal:8443/v1" in cleaned
    assert "tester@example.com" in cleaned
    assert "12345+bot@users.noreply.github.com" in cleaned
    assert "~\\AppData\\Local\\gflow" in cleaned
    assert "~/.config/gflow" in cleaned
    assert "~/Library" in cleaned

    # 幂等性：重复脱敏不失真
    assert redact_secrets(cleaned) == cleaned


def test_store_and_router_redact_persisted_errors_and_history(tmp_path: Path):
    db_file = tmp_path / "pool.db"
    store = PoolStore(db_file)
    raw_proxy = _sample_secret_proxy()
    store.sync_accounts(
        [
            AccountConfig(
                name="s1",
                profile="p1",
                lanes=[LaneType.VIDEO_GEN],
                proxy=raw_proxy,
                initial_credits=5000,
            ),
            AccountConfig(
                name="s2",
                profile="p2",
                lanes=[LaneType.VIDEO_GEN],
                proxy="",
                initial_credits=5000,
            ),
        ]
    )

    secret_err = _sample_secret_blob()

    class LeakyExecutor:
        def run_image(self, slot, prompt, **kwargs):
            return RunResult(files=[])

        def run_video(self, slot, prompt, **kwargs):
            if slot.name == "s1":
                raise SlotRateLimitError(secret_err)
            raise BudgetRejectedError(secret_err)

        def run_video_edit(self, slot, source, prompt, **kwargs):
            return RunResult(files=[])

        def probe_credits(self, slot):
            return None

    router = PoolRouter(store, LeakyExecutor(), max_failover_attempts=2)
    with pytest.raises(BudgetRejectedError) as exc_info:
        router.dispatch(
            lane=LaneType.VIDEO_GEN,
            action="video_t2v",
            prompt="test",
            min_credits=10,
            require_upload_consent=False,
            fn=lambda s: router.executor.run_video(s, "test"),
        )

    assert "p@ssSecret99" not in str(exc_info.value)
    assert "s3cr3tPass" not in str(exc_info.value)
    assert "super_secret_cookie_val" not in str(exc_info.value)
    assert "AlicePrivate" not in str(exc_info.value)

    # 直查 SQLite 原始表，确认 slots.last_error、tasks.error 与 meta_json 已全部脱敏落盘
    with sqlite3.connect(db_file) as conn:
        slot_err = conn.execute("SELECT last_error FROM slots WHERE name='s1'").fetchone()[0]
        task_row = conn.execute("SELECT error, meta_json FROM tasks").fetchone()

    for persisted in (slot_err, task_row[0], task_row[1]):
        assert persisted
        assert "s3cr3tPass" not in persisted
        assert "super_secret_cookie_val" not in persisted
        assert "AlicePrivate" not in persisted
        assert "alice.private" not in persisted


def test_api_and_mcp_mask_proxy_and_secrets(tmp_path: Path):
    store = PoolStore(tmp_path / "pool.db")
    raw_proxy = _sample_secret_proxy()
    store.sync_accounts(
        [
            AccountConfig(
                name="vip-1",
                profile="p_vip",
                lanes=[LaneType.VIDEO_GEN],
                proxy=raw_proxy,
                initial_credits=8000,
            )
        ]
    )
    store.mark_needs_auth("vip-1", _sample_secret_blob())

    class DummyEx:
        def run_image(self, *a, **kw):
            return RunResult(files=[])

        def run_video(self, *a, **kw):
            return RunResult(files=[])

        def run_video_edit(self, *a, **kw):
            return RunResult(files=[])

        def probe_credits(self, slot):
            return 8000

    router = PoolRouter(store, DummyEx())
    app = create_web_app(db_path=tmp_path / "pool.db", store=store, router=router)
    client = TestClient(app)

    res_status = client.get("/api/pool/status")
    assert res_status.status_code == 200
    status_json = res_status.json()
    slot_data = status_json["slots"][0]
    assert slot_data["proxy"] == "socks5://***:***@10.20.30.40:1080"
    assert "p@ssSecret99" not in json.dumps(status_json)
    assert "super_secret_cookie_val" not in json.dumps(status_json)
    assert "AlicePrivate" not in json.dumps(status_json)

    # 验证 MCP tool: pool_status 与 pool_reset_slot 同样掩码代理
    mcp = create_mcp_app(store=store, router=router)

    async def _call_mcp():
        st_res = await mcp.call_tool("pool_status", {})
        rst_res = await mcp.call_tool("pool_reset_slot", {"slot_name": "vip-1", "new_credits": 9000})
        return st_res, rst_res

    st_res, rst_res = anyio.run(_call_mcp)
    st_text = json.dumps(st_res.model_dump(), ensure_ascii=False)
    rst_text = json.dumps(rst_res.model_dump(), ensure_ascii=False)

    assert "socks5://***:***@10.20.30.40:1080" in st_text
    assert "p@ssSecret99" not in st_text
    assert "super_secret_cookie_val" not in st_text

    assert "socks5://***:***@10.20.30.40:1080" in rst_text
    assert "p@ssSecret99" not in rst_text

    # HTTP reset 接口也必须返回脱敏代理
    store.mark_cooldown("vip-1", 30.0, _sample_secret_blob())
    res_reset = client.post("/api/slots/vip-1/reset", json={"new_credits": 9500})
    assert res_reset.status_code == 200
    assert res_reset.json()["slot"]["proxy"] == "socks5://***:***@10.20.30.40:1080"
    assert "p@ssSecret99" not in res_reset.text


def test_gflow_runner_redacts_tail_and_logs_probe_error(monkeypatch, caplog):
    slot = SlotState(
        name="runner-1",
        profile="p_run",
        lanes=[LaneType.IMAGE_DIRECT.value],
        proxy=_sample_secret_proxy(),
    )
    ex = SubprocessGflowExecutor(gflow_bin="gflow", timeout_sec=15)

    leaky_stderr = ("x" * 200) + "\n" + _sample_secret_blob()

    def fake_run_exit46(*args, **kwargs):
        return subprocess.CompletedProcess(args=args[0], returncode=46, stdout="", stderr=leaky_stderr)

    monkeypatch.setattr(subprocess, "run", fake_run_exit46)
    with pytest.raises(SlotAuthError) as auth_exc:
        ex.run_image(slot, prompt="hello")
    msg = str(auth_exc.value)
    assert "s3cr3tPass" not in msg
    assert "fakeOAuthTokenValue123456" not in msg
    assert "super_secret_cookie_val" not in msg
    assert "AlicePrivate" not in msg

    # probe_credits 失败时必须显式记录脱敏日志与 last_probe_error，不得静默吞异常
    with caplog.at_level(logging.WARNING):
        credits_val = ex.probe_credits(slot)
    assert credits_val is None
    assert ex.last_probe_error is not None
    assert "s3cr3tPass" not in ex.last_probe_error
    assert "AlicePrivate" not in ex.last_probe_error
    assert any("探测账号 [runner-1] 剩余积分失败" in rec.message for rec in caplog.records)
    assert "s3cr3tPass" not in caplog.text

    # 测试超时路径脱敏
    def fake_timeout(*args, **kwargs):
        raise subprocess.TimeoutExpired(
            cmd=args[0],
            timeout=15,
            output=b"",
            stderr=leaky_stderr.encode("utf-8"),
        )

    monkeypatch.setattr(subprocess, "run", fake_timeout)
    with pytest.raises(SlotRateLimitError) as to_exc:
        ex.run_image(slot, prompt="hello")
    assert "s3cr3tPass" not in str(to_exc.value)
    assert "super_secret_cookie_val" not in str(to_exc.value)


def test_web_ui_prevents_dom_xss_and_masks_proxy():
    # 验证页面脚本不再使用 innerHTML 拼接动态状态或内联 onclick 注入，改为安全 DOM 绑定
    assert ".innerHTML" not in DASHBOARD_HTML
    assert "onclick=\"resetSlot(" not in DASHBOARD_HTML
    assert "function escapeHtml(" in DASHBOARD_HTML
    assert "function maskProxyDisplay(" in DASHBOARD_HTML
    assert "SAFE_STATUS" in DASHBOARD_HTML
    assert "textContent" in DASHBOARD_HTML
    assert "addEventListener('click'" in DASHBOARD_HTML
    # 验证没有危险的动态 html 拼接模式
    assert re.search(r"innerHTML\s*=", DASHBOARD_HTML) is None


def test_check_secrets_cli_positive_and_negative(tmp_path: Path):
    repo = tmp_path / "demo_repo"
    repo.mkdir()
    subprocess.run(["git", "init"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "tester"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.email", "tester@example.com"], cwd=repo, check=True)

    # 1. 正用例：干净配置文件与源码
    (repo / "config").mkdir()
    (repo / "config" / "accounts.example.json").write_text(
        json.dumps({"accounts": [{"name": "demo", "proxy": "http://127.0.0.1:17890"}]}),
        encoding="utf-8",
    )
    (repo / "app.py").write_text("print('safe example: tester@example.com')\n", encoding="utf-8")
    subprocess.run(["git", "add", "config/accounts.example.json", "app.py"], cwd=repo, check=True)

    script_path = Path(__file__).resolve().parent.parent / "scripts" / "check_secrets.py"
    ok_proc = subprocess.run(
        [sys.executable, str(script_path), "--root", str(repo)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    assert ok_proc.returncode == 0
    assert cli_main(["check-secrets", "--root", str(repo)]) == 0

    # 2. 反用例 A：暂存区包含敏感账密、邮箱、本地家目录路径与禁止字段
    forbidden_key = "profile_" + "owner"
    leaky_py = repo / "leaky.py"
    leaky_py.write_text(
        _sample_secret_blob() + f"\n{forbidden_key} = 'secret'\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "add", "leaky.py"], cwd=repo, check=True)

    bad_proc = subprocess.run(
        [sys.executable, str(script_path), "--root", str(repo)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    assert bad_proc.returncode == 1
    assert "[BLOCKED]" in bad_proc.stderr
    assert "proxy_credentials" in bad_proc.stderr
    assert "local_home_path" in bad_proc.stderr
    assert "real_email" in bad_proc.stderr
    assert "forbidden_private_field" in bad_proc.stderr
    assert cli_main(["check-secrets", "--root", str(repo)]) == 1

    # 清理 leaky.py 并测试反用例 B：禁止的本地配置文件/数据库/cookies 文件名
    subprocess.run(["git", "rm", "-f", "leaky.py"], cwd=repo, check=True, capture_output=True)
    (repo / "config" / "accounts.local.json").write_text("{}", encoding="utf-8")
    (repo / "pool_state.db").write_bytes(b"SQLite format 3\x00")
    subprocess.run(["git", "add", "-f", "config/accounts.local.json", "pool_state.db"], cwd=repo, check=True)

    bad_file_proc = subprocess.run(
        [sys.executable, str(script_path), "--root", str(repo)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    assert bad_file_proc.returncode == 1
    assert "accounts.local.json" in bad_file_proc.stderr
    assert "pool_state.db" in bad_file_proc.stderr


def test_gitignore_blocks_sensitive_artifacts():
    repo_root = Path(__file__).resolve().parent.parent
    must_ignore = [
        "config/accounts.local.json",
        "sub/accounts.local.yaml",
        "foo.local.json",
        "config/prod.json",
        "pool_state.db",
        "pool_state.DB",
        "pool_state.db-wal",
        "pool.sqlite",
        "pool.sqlite3",
        "app.log",
        "logs/runner.txt",
        "debug.png",
        "screenshots/frame.webp",
        "clip.mp4",
        "clip.mov",
        "clip.webm",
        "chrome_profile_01/Default/Cookies",
        "chrome-data/state",
        "user_data/Default",
        "my_storage_state.json",
        "auth_google.json",
        "session_01.json",
        "cookies.txt",
        ".tmp_asm_merged/seg_000.mp4",
    ]
    for path in must_ignore:
        res = subprocess.run(
            ["git", "check-ignore", "--no-index", "-q", path],
            cwd=repo_root,
        )
        assert res.returncode == 0, f".gitignore 未拦截敏感路径: {path}"

    # 白名单配置模板绝不能被误忽略
    res_example = subprocess.run(
        ["git", "check-ignore", "--no-index", "-q", "config/accounts.example.json"],
        cwd=repo_root,
    )
    assert res_example.returncode == 1
