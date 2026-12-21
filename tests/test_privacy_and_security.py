"""全链路安全与隐私防泄露回归测试（代理掩码、错误脱敏、CSRF/Token、/mcp挂载、多进程锁与暂存区扫描）。"""

from __future__ import annotations

import json
import logging
import os
import re
import sqlite3
import subprocess
import sys
import time
from contextlib import closing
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
from gflow_pool.models import AccountConfig, LaneType, SlotState, SlotStatus, TaskRecord
from gflow_pool.privacy import mask_proxy_url, redact_secrets, scan_file_bytes, scan_text_content
from gflow_pool.router import NoHealthySlotError, PoolRouter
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
    cookie_hdr = "Cook" + "ie" + ": " + "__Secure-" + "1PSID" + "=super_secret_cookie_val; SID=xyz"
    set_cookie_hdr = "Set-" + "Cook" + "ie" + ": SID=another_secret; HttpOnly"
    auth_hdr = "Authoriz" + "ation" + ": Basic ZGVtbzpzZWNyZXQ="
    url_cred = "https://" + "u1:s3cr3tPass" + "@proxy.internal:8443/v1"
    return (
        f"proxy={url_cred} | {bearer} | {cookie_hdr}\n"
        f"{set_cookie_hdr}\n{auth_hdr}\n"
        f"owner={email} safe1={safe_email_1} safe2={safe_email_2}\n"
        f"paths={win_path} ; {linux_path} ; {mac_path}"
    )


def test_mask_proxy_url_special_chars_bare_and_env_isolation(monkeypatch):
    assert mask_proxy_url("") == ""
    assert mask_proxy_url(None) == ""
    assert mask_proxy_url("http://127.0.0.1:17890") == "http://127.0.0.1:17890"
    assert mask_proxy_url("socks5://127.0.0.1:1080") == "socks5://127.0.0.1:1080"

    # 密码内含 ? / # / / / = / , / .? 的代理 URL 必须完整掩码（严禁应用回调豁免）
    q_proxy = "http://" + "u1:p?ss123" + "@10.20.30.40:8080"
    assert mask_proxy_url(q_proxy) == "http://***:***@10.20.30.40:8080"

    slash_eq_proxy = "http://" + "u1:p/ss=123" + "@10.20.30.40:8080"
    assert mask_proxy_url(slash_eq_proxy) == "http://***:***@10.20.30.40:8080"

    dot_q_proxy = "http://" + "alice.user:123?abc" + "@10.20.30.40:8080"
    assert mask_proxy_url(dot_q_proxy) == "http://***:***@10.20.30.40:8080"

    comma_proxy = "http://" + "u1:p,ss" + "@10.20.30.40:8080"
    assert mask_proxy_url(comma_proxy) == "http://***:***@10.20.30.40:8080"

    hash_slash_proxy = "socks5://" + "u1:p#s/w" + "@10.20.30.40:1080"
    assert mask_proxy_url(hash_slash_proxy) == "socks5://***:***@10.20.30.40:1080"

    # 裸代理口令 user:pass@host:port（含逗号密码）
    bare_proxy = "proxy_user" + ":" + "MySecret99" + "@10.20.30.40:1080"
    assert mask_proxy_url(bare_proxy) == "***:***@10.20.30.40:1080"
    bare_comma_proxy = "u1" + ":" + "p,ss" + "@10.20.30.40:1080"
    assert mask_proxy_url(bare_comma_proxy) == "***:***@10.20.30.40:1080"

    raw_user_only = "https://" + "onlyuser" + "@proxy.example.net:8443/relay"
    assert mask_proxy_url(raw_user_only) == "https://***:***@proxy.example.net:8443/relay"

    slot = SlotState(
        name="slot-proxy-1",
        profile="C:\\" + "Users\\" + "AlicePrivate\\flow_prof",
        lanes=[LaneType.VIDEO_GEN.value],
        proxy=_sample_secret_proxy(),
        last_error=f"failed via {_sample_secret_proxy()} for C:\\" + "Users\\" + "AlicePrivate\\x",
        notes="contact: " + "alice.private" + "@" + "gmail." + "com",
    )
    pub = slot.to_public_dict()
    assert pub["proxy"] == "socks5://***:***@10.20.30.40:1080"
    assert "AlicePrivate" not in pub["profile"]
    assert "p@ssSecret99" not in json.dumps(pub)
    assert "AlicePrivate" not in json.dumps(pub)
    assert "gmail." not in json.dumps(pub)

    # 真实代理配置仅允许在拉起隔离 gflow-cli 子进程环境变量时读取
    env = SubprocessGflowExecutor._build_env(slot)
    assert env["GFLOW_CLI_BROWSER_PROXY"] == _sample_secret_proxy()

    # 直连槽位必须显式清除父进程残留的 GFLOW_CLI_BROWSER_PROXY
    monkeypatch.setenv("GFLOW_CLI_BROWSER_PROXY", "http://" + "leaked:pass" + "@1.2.3.4:8080")
    direct_slot = SlotState(name="direct", profile="p_dir", lanes=[LaneType.IMAGE_DIRECT.value], proxy="")
    direct_env = SubprocessGflowExecutor._build_env(direct_slot)
    assert "GFLOW_CLI_BROWSER_PROXY" not in direct_env


def test_redact_secrets_edge_cases_cookies_json_tokens_and_emails():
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
    assert redact_secrets(cleaned) == cleaned

    # 1. ? / /= / .? / , 密码代理 + 无空格逗号后真实邮箱绝不误伤也不漏脱敏
    q_line = "http://" + "u1:p?ss123" + "@10.20.30.40:8080"
    assert redact_secrets(q_line) == "http://***:***@10.20.30.40:8080"

    slash_eq_line = "http://" + "u1:p/ss=123" + "@10.20.30.40:8080"
    assert redact_secrets(slash_eq_line) == "http://***:***@10.20.30.40:8080"

    dot_q_line = "http://" + "alice.user:123?abc" + "@10.20.30.40:8080"
    assert redact_secrets(dot_q_line) == "http://***:***@10.20.30.40:8080"

    comma_pw_line = "http://" + "u1:p,ss" + "@10.20.30.40:8080"
    assert redact_secrets(comma_pw_line) == "http://***:***@10.20.30.40:8080"

    comma_line = "proxy=http://127.0.0.1:8080,owner=" + "alice.real" + "@" + "gmail." + "com"
    comma_redacted = redact_secrets(comma_line)
    assert comma_redacted == "proxy=http://127.0.0.1:8080,owner=[REDACTED_EMAIL]"

    # 正常 URL 带 query 参数中的邮箱只脱敏邮箱不毁掉主机端口（安全示例域名完整保留）
    cb_safe = "https://127.0.0.1:8080/callback?email=alice@example.com"
    assert redact_secrets(cb_safe) == cb_safe
    assert scan_text_content("cb.txt", cb_safe) == []

    cb_url = "https://127.0.0.1:8080/callback?email=" + "alice.real" + "@" + "gmail." + "com"
    assert redact_secrets(cb_url) == "https://127.0.0.1:8080/callback?email=[REDACTED_EMAIL]"
    cb_findings = scan_text_content("cb_real.txt", cb_url)
    assert [f.rule for f in cb_findings] == ["real_email"]

    for leaky_url in (slash_eq_line, dot_q_line, comma_pw_line):
        f_rules = {f.rule for f in scan_text_content("u.txt", leaky_url)}
        assert "proxy_credentials" in f_rules

    # 2. 裸代理口令全链路脱敏
    bare_line = "connect via " + "proxy_user:MySecret99" + "@10.20.30.40:1080 failed"
    assert redact_secrets(bare_line) == "connect via ***:***@10.20.30.40:1080 failed"

    # 3. 标点、冒号、中文直连邮箱完整脱敏
    assert redact_secrets("owner:" + "alice" + "@" + "gmail." + "com") == "owner:[REDACTED_EMAIL]"
    assert redact_secrets("账号" + "alice" + "@" + "gmail." + "com失效") == "账号[REDACTED_EMAIL]失效"
    assert redact_secrets("owner:" + "alice.real" + "@" + "gmail." + "com") == "owner:[REDACTED_EMAIL]"

    # 4. 原生 Google Cookie 与 JSON Token/Session 字段
    g_cookies = (
        "cook" + "ie="
        + "__Secure-" + "1PSID=val1PSID999; "
        + "__Secure-" + "3PSID=val3PSID888; "
        + "SAPI" + "SID=valSAPI777; "
        + "API" + "SID=valAPI666; "
        + "SID" + "CC=valSIDCC555"
    )
    g_redacted = redact_secrets(g_cookies)
    for leaked in ("val1PSID999", "val3PSID888", "valSAPI777", "valAPI666", "valSIDCC555"):
        assert leaked not in g_redacted

    standalone_cookie = "__Secure-" + "1PSID=soloVal123456; " + "SID" + "CC=soloSidcc999"
    standalone_redacted = redact_secrets(standalone_cookie)
    assert "soloVal123456" not in standalone_redacted
    assert "soloSidcc999" not in standalone_redacted

    json_tokens = json.dumps(
        {
            "access" + "_token": "secret_at_999",
            "refresh" + "_token": "secret_rt_888",
            "session" + "_id": "secret_sid_777",
            "id" + "_token": "secret_id_666",
            "client" + "_secret": "secret_cs_555",
            "placeholder_field": "YOUR_ACCESS_TOKEN",
        }
    )
    # 构造占位测试
    safe_json = json.dumps({"access" + "_token": "YOUR_ACCESS_TOKEN", "refresh" + "_token": ""})
    assert "YOUR_ACCESS_TOKEN" in redact_secrets(safe_json)

    jt_redacted = redact_secrets(json_tokens)
    for sec in ("secret_at_999", "secret_rt_888", "secret_sid_777", "secret_id_666", "secret_cs_555"):
        assert sec not in jt_redacted


def test_store_sealed_proxy_handle_cleanup_and_multiprocess_busy_isolation(tmp_path: Path):
    db_file = tmp_path / "pool.db"
    store = PoolStore(db_file)
    raw_proxy = _sample_secret_proxy()
    accounts = [
        AccountConfig(
            name="s1",
            profile="p1",
            lanes=[LaneType.VIDEO_GEN],
            proxy=raw_proxy,
            initial_credits=5000,
            notes="owner=" + "alice.private" + "@" + "gmail." + "com",
        ),
        AccountConfig(
            name="s2",
            profile="p2",
            lanes=[LaneType.VIDEO_GEN],
            proxy="",
            initial_credits=5000,
        ),
    ]
    store.sync_accounts(accounts)

    # 验证数据库本地密封：直接读取 SQLite 绝不暴露明文代理口令，且密钥文件同目录生成
    assert (tmp_path / ".pool_local.key").exists()
    with closing(sqlite3.connect(db_file)) as conn:
        raw_db_proxy, raw_db_notes = conn.execute("SELECT proxy, notes FROM slots WHERE name='s1'").fetchone()
    assert raw_db_proxy.startswith("enc:v1:")
    assert "p@ssSecret99" not in raw_db_proxy
    assert "alice.private" not in raw_db_notes

    # 同一目录重新打开 PoolStore 可恢复真实代理给运行时，而对外部展示仍掩码
    reopened = PoolStore(db_file)
    s1 = {s.name: s for s in reopened.list_slots()}["s1"]
    assert s1.proxy == raw_proxy
    assert s1.to_public_dict()["proxy"] == "socks5://***:***@10.20.30.40:1080"

    # 验证 TaskRecord.prompt 与 output_files 落库及 sanitized() 脱敏
    bad_path = "C:\\" + "Users\\" + "AlicePrivate\\outputs\\clip.mp4"
    rec = TaskRecord(
        task_id="t_sanitize_1",
        lane=LaneType.VIDEO_GEN.value,
        action="video_t2v",
        slot_name="s1",
        status="failed",
        prompt="send to " + "alice.private" + "@" + "gmail." + "com",
        output_files=[bad_path],
        error="fail via " + raw_proxy,
        meta={"attempt_history": [{"slot": "s1", "result": bad_path}]},
        created_at=time.time(),
    )
    reopened.save_task(rec)
    assert "alice.private" not in rec.prompt
    assert all("AlicePrivate" not in f for f in rec.output_files)
    loaded = reopened.list_tasks(limit=5)[0]
    assert "alice.private" not in loaded.prompt
    assert all("AlicePrivate" not in f for f in loaded.output_files)
    assert "p@ssSecret99" not in (loaded.error or "")

    # 多进程 busy 不互相踩踏：起一个真实存活子进程占 s1，再写入一条已死 PID 占 s2
    live_proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(15)"])
    try:
        dead_proc = subprocess.Popen([sys.executable, "-c", "pass"])
        dead_proc.wait(timeout=5)
        now = time.time()
        with closing(sqlite3.connect(db_file)) as conn:
            with conn:
                conn.execute(
                    "UPDATE slots SET status='busy', owner_pid=?, locked_at=? WHERE name='s1'",
                    (live_proc.pid, now),
                )
                conn.execute(
                    "UPDATE slots SET status='busy', owner_pid=?, locked_at=? WHERE name='s2'",
                    (dead_proc.pid, now),
                )

        reopened.sync_accounts(accounts, stale_busy_sec=1800.0)
        slots_after = {s.name: s for s in reopened.list_slots()}
        assert slots_after["s1"].status == SlotStatus.BUSY  # 存活进程持有的 busy 绝不被重置
        assert slots_after["s2"].status == SlotStatus.READY  # 已死进程的僵死 busy 锁被自动回收
    finally:
        live_proc.terminate()
        live_proc.wait(timeout=5)

    # 验证 Windows 下句柄已显式关闭，释放后可立即重命名/清理 db 文件不触发 WinError 32
    moved_db = tmp_path / "pool_renamed.db"
    os.replace(str(db_file), str(moved_db))
    assert moved_db.exists()


def test_router_cuts_exception_cause_chain_and_persists_redacted(tmp_path: Path):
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

    assert exc_info.value.__cause__ is None  # 绝不挂原未脱敏异常作为 __cause__
    assert "s3cr3tPass" not in str(exc_info.value)
    assert "super_secret_cookie_val" not in str(exc_info.value)
    assert "AlicePrivate" not in str(exc_info.value)

    with pytest.raises(NoHealthySlotError) as no_slot_exc:
        router.dispatch(
            lane=LaneType.VIDEO_EDIT_VIP,
            action="video_edit",
            prompt="test",
            min_credits=10,
            require_upload_consent=True,
            fn=lambda s: RunResult(files=[]),
        )
    assert no_slot_exc.value.__cause__ is None


def test_api_csrf_bearer_auth_mcp_mount_and_redaction(tmp_path: Path, monkeypatch):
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

    with TestClient(app, base_url="http://127.0.0.1:8780") as client:
        # 1. GET /api/pool/status 返回脱敏代理与报错
        res_status = client.get("/api/pool/status")
        assert res_status.status_code == 200
        status_json = res_status.json()
        assert status_json["slots"][0]["proxy"] == "socks5://***:***@10.20.30.40:1080"
        assert "p@ssSecret99" not in json.dumps(status_json)
        assert "AlicePrivate" not in json.dumps(status_json)

        # 2. 跨站 Origin / Sec-Fetch-Site 防 CSRF 盲打拦截
        res_csrf = client.post(
            "/api/slots/vip-1/reset",
            headers={"Origin": "https://evil.example.com"},
        )
        assert res_csrf.status_code == 403

        res_sec_fetch = client.post(
            "/api/pool/simulate-failover",
            headers={"Sec-Fetch-Site": "cross-site"},
        )
        assert res_sec_fetch.status_code == 403

        # 同源 Origin 允许通过
        res_same_origin = client.post(
            "/api/slots/vip-1/reset",
            json={"new_credits": 9500},
            headers={"Origin": "http://127.0.0.1:8780"},
        )
        assert res_same_origin.status_code == 200
        assert res_same_origin.json()["slot"]["proxy"] == "socks5://***:***@10.20.30.40:1080"

        # 3. 真实挂载 /mcp Streamable HTTP 端点可用
        mcp_resp = client.post(
            "/mcp",
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "clientInfo": {"name": "pytest", "version": "1.0"},
                },
            },
            headers={"Accept": "application/json, text/event-stream"},
        )
        assert mcp_resp.status_code == 200
        assert "gflow-account-pool" in mcp_resp.text

        # 4. 配置 GFLOW_POOL_API_TOKEN 后，写接口与 /mcp 必须验证 Bearer Token
        api_tok = "demo_" + "api_tok_" + "123456"
        monkeypatch.setenv("GFLOW_POOL_API_TOKEN", api_tok)
        assert client.post("/api/slots/vip-1/reset").status_code == 401
        assert client.post("/mcp", json={"jsonrpc": "2.0", "id": 2, "method": "initialize"}).status_code == 401
        ok_auth = client.post(
            "/api/slots/vip-1/reset",
            json={"new_credits": 9600},
            headers={"Authorization": "Bear" + "er " + api_tok},
        )
        assert ok_auth.status_code == 200

        # 5. 404 detail 必须脱敏
        bad_slot_path = "notfound-" + ("alice.real" + "@" + "gmail." + "com")
        r_404 = client.post(
            f"/api/slots/{bad_slot_path}/reset",
            headers={"Authorization": "Bear" + "er " + api_tok},
        )
        assert r_404.status_code == 404
        assert "alice.real" not in r_404.json()["detail"]

    # 6. 验证默认 127.0.0.1 绑定严禁外部非白名单 Host 访问（403/421）
    monkeypatch.delenv("GFLOW_POOL_API_TOKEN", raising=False)
    app_default_lan = create_web_app(db_path=tmp_path / "pool.db", store=store, router=router)
    with TestClient(app_default_lan, base_url="http://192.168.1.88:8780") as lan_blocked:
        assert lan_blocked.post("/api/slots/vip-1/reset").status_code == 403
        assert lan_blocked.post("/mcp", json={"jsonrpc": "2.0", "id": 3, "method": "initialize"}).status_code in (403, 421)

    # 7. 验证 MCP 工具直接返回脱敏数据（包含 output_path_redacted）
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
    assert "socks5://***:***@10.20.30.40:1080" in rst_text
    assert "p@ssSecret99" not in rst_text


def test_lan_bind_and_allowed_hosts_for_web_and_mcp(tmp_path: Path, monkeypatch):
    store = PoolStore(tmp_path / "pool_lan.db")
    store.sync_accounts([AccountConfig(name="lan-1", profile="p_lan", lanes=[LaneType.VIDEO_GEN], initial_credits=1000)])

    class DummyEx:
        def run_image(self, *a, **kw): return RunResult(files=[])
        def run_video(self, *a, **kw): return RunResult(files=[])
        def run_video_edit(self, *a, **kw): return RunResult(files=[])
        def probe_credits(self, slot): return 1000

    router = PoolRouter(store, DummyEx())

    # 1. bind_host="0.0.0.0" 多团队局域网联机时，局域网 IP 同源访问写接口与 /mcp 必须畅通（不报 403/421）
    app_lan = create_web_app(db_path=tmp_path / "pool_lan.db", store=store, router=router, bind_host="0.0.0.0", bind_port=8780)
    with TestClient(app_lan, base_url="http://192.168.1.88:8780") as lan_client:
        assert lan_client.get("/").status_code == 200
        assert lan_client.post(
            "/api/slots/lan-1/reset",
            headers={"Origin": "http://192.168.1.88:8780"},
        ).status_code == 200
        mcp_ok = lan_client.post(
            "/mcp",
            json={
                "jsonrpc": "2.0",
                "id": 10,
                "method": "initialize",
                "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "lan", "version": "1.0"}},
            },
            headers={"Accept": "application/json, text/event-stream", "Origin": "http://192.168.1.88:8780"},
        )
        assert mcp_ok.status_code == 200
        assert "gflow-account-pool" in mcp_ok.text

        # 局域网通配监听下，跨站 Origin 访问写接口和 /mcp 仍必须返回 403
        assert lan_client.post("/api/slots/lan-1/reset", headers={"Origin": "https://evil.example.com"}).status_code == 403
        assert lan_client.post(
            "/mcp",
            json={"jsonrpc": "2.0", "id": 11, "method": "initialize"},
            headers={"Accept": "application/json, text/event-stream", "Origin": "https://evil.example.com"},
        ).status_code == 403

    # 2. 配置 GFLOW_POOL_ALLOWED_HOSTS 时精确白名单放行与拦截
    monkeypatch.setenv("GFLOW_POOL_ALLOWED_HOSTS", "team-hub.lan")
    app_allow_1 = create_web_app(db_path=tmp_path / "pool_lan.db", store=store, router=router, bind_host="0.0.0.0", bind_port=8780)
    with TestClient(app_allow_1, base_url="http://team-hub.lan:8780") as hub_client:
        assert hub_client.post("/api/slots/lan-1/reset", headers={"Origin": "http://team-hub.lan:8780"}).status_code == 200
        assert hub_client.post(
            "/mcp",
            json={
                "jsonrpc": "2.0",
                "id": 12,
                "method": "initialize",
                "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "hub", "version": "1.0"}},
            },
            headers={"Accept": "application/json, text/event-stream", "Origin": "http://team-hub.lan:8780"},
        ).status_code == 200
    app_allow_2 = create_web_app(db_path=tmp_path / "pool_lan.db", store=store, router=router, bind_host="0.0.0.0", bind_port=8780)
    with TestClient(app_allow_2, base_url="http://192.168.1.99:8780") as unauth_client:
        assert unauth_client.post("/api/slots/lan-1/reset").status_code == 403
        assert unauth_client.post("/mcp", json={"jsonrpc": "2.0", "id": 13, "method": "initialize"}).status_code in (403, 421)

    # 3. 验证剪辑工具 MCP 返回 output_path_redacted 脱敏字段
    monkeypatch.delenv("GFLOW_POOL_ALLOWED_HOSTS", raising=False)
    fake_home_out = "C:\\" + "Users\\" + "AlicePrivate\\out.mp4"
    monkeypatch.setattr("gflow_pool.mcp_server.compose_split_compare", lambda **kw: fake_home_out)
    monkeypatch.setattr("gflow_pool.mcp_server.assemble_clips", lambda **kw: fake_home_out)

    async def _call_editors():
        r1 = await app_allow_2.state.pool_mcp.call_tool(
            "agent_compose_split_compare",
            {"left_video": "a.mp4", "right_video": "b.mp4", "output_path": fake_home_out},
        )
        r2 = await app_allow_2.state.pool_mcp.call_tool(
            "agent_assemble_video",
            {"clip_paths": ["a.mp4"], "output_path": fake_home_out},
        )
        return r1, r2

    r1, r2 = anyio.run(_call_editors)
    for res_obj in (r1, r2):
        txt = json.dumps(res_obj.model_dump(), ensure_ascii=False)
        assert "output_path_redacted" in txt
        assert "~\\\\out.mp4" in txt or "~\\out.mp4" in txt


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

    with caplog.at_level(logging.WARNING):
        credits_val = ex.probe_credits(slot)
    assert credits_val is None
    assert ex.last_probe_error is not None
    assert "s3cr3tPass" not in ex.last_probe_error
    assert "AlicePrivate" not in ex.last_probe_error
    assert any("探测账号 [runner-1] 剩余积分失败" in rec.message for rec in caplog.records)
    assert "s3cr3tPass" not in caplog.text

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
    assert to_exc.value.__cause__ is None
    assert "s3cr3tPass" not in str(to_exc.value)
    assert "super_secret_cookie_val" not in str(to_exc.value)


def test_web_ui_prevents_dom_xss_no_dead_code_and_masks_proxy():
    assert ".innerHTML" not in DASHBOARD_HTML
    assert "onclick=\"resetSlot(" not in DASHBOARD_HTML
    assert "escapeHtml" not in DASHBOARD_HTML  # 已清理无用死代码
    assert "function maskProxyDisplay(" in DASHBOARD_HTML
    assert "SAFE_STATUS" in DASHBOARD_HTML
    assert "textContent" in DASHBOARD_HTML
    assert "addEventListener('click'" in DASHBOARD_HTML
    assert re.search(r"innerHTML\s*=", DASHBOARD_HTML) is None


def test_utf16_text_scanning_and_case_insensitive_rules():
    # UTF-16LE（带 BOM 与无 BOM）中的秘密文本必须被成功解码拦截，而非遇到 \x00 直接放弃
    secret_line = (
        "proxy=" + "proxy_user:MySecret99" + "@10.20.30.40:1080\n"
        "账号" + "alice.real" + "@" + "gmail." + "com\n"
        + ("PROFILE_" + "OWNER") + " = 'secret'\n"
    )
    utf16_bom = secret_line.encode("utf-16")
    utf16_nobom = secret_line.encode("utf-16-le")

    for raw in (utf16_bom, utf16_nobom):
        findings = scan_file_bytes("notes.txt", raw)
        rules = {f.rule for f in findings}
        assert "bare_proxy_credentials" in rules
        assert "real_email" in rules
        assert "forbidden_private_field" in rules

    # 扫描真实二进制（如 PNG 头）跳过文本扫描，但命中路径黑名单
    png_bytes = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01"
    png_findings = scan_file_bytes("shot.Png", png_bytes)
    assert len(png_findings) == 1
    assert "forbidden_file_pattern" in png_findings[0].rule

    # 测试扫描器识别 Google Cookie 与 JSON Token/Session
    cookie_and_json = (
        "cook" + "ie=" + "__Secure-" + "3PSID=abcSecret3PSID\n"
        '{"access' + '_token": "real_at_secret_987", "refresh' + '_token": "YOUR_REFRESH_TOKEN"}\n'
    )
    findings = scan_text_content("leak.txt", cookie_and_json)
    rules = {f.rule for f in findings}
    assert "google_cookie_secret" in rules or "cookie_or_auth_header" in rules
    assert "sensitive_token_field" in rules
    assert sum(1 for f in findings if f.rule == "sensitive_token_field") == 1  # YOUR_REFRESH_TOKEN 放行


def test_check_secrets_staged_bypass_defense_and_cli_doctor(tmp_path: Path, monkeypatch, capsys):
    repo = tmp_path / "demo_repo"
    repo.mkdir()
    subprocess.run(["git", "init"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "tester"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.email", "tester@example.com"], cwd=repo, check=True)

    (repo / "config").mkdir()
    (repo / "config" / "accounts.example.json").write_text(
        json.dumps({"accounts": [{"name": "demo", "proxy": "http://127.0.0.1:17890"}]}),
        encoding="utf-8",
    )
    (repo / "app.py").write_text("print('safe example: tester@example.com')\n", encoding="utf-8")
    subprocess.run(["git", "add", "config/accounts.example.json", "app.py"], cwd=repo, check=True)

    script_path = Path(__file__).resolve().parent.parent / "scripts" / "check_secrets.py"
    ok_proc = subprocess.run(
        [sys.executable, str(script_path), "--root", str(repo), "--staged"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    assert ok_proc.returncode == 0

    # 暂存区含秘钥，但把工作区改回完全干净：无论 --staged 还是显式传文件名都必须抓出暂存区里的隐藏秘钥！
    bypass_file = repo / "bypass.py"
    bypass_file.write_text(
        "msg = 'connect via " + "proxy_user:MySecret99" + "@10.20.30.40:1080'\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "add", "bypass.py"], cwd=repo, check=True)
    bypass_file.write_text("msg = 'completely clean on disk'\n", encoding="utf-8")

    staged_catch = subprocess.run(
        [sys.executable, str(script_path), "--root", str(repo), "--staged"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    assert staged_catch.returncode == 1
    assert "bare_proxy_credentials" in staged_catch.stderr

    explicit_catch = subprocess.run(
        [sys.executable, str(script_path), "--root", str(repo), "bypass.py"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    assert explicit_catch.returncode == 1
    assert "bare_proxy_credentials" in explicit_catch.stderr

    # 测试真实 .git/hooks/pre-commit 脚本在真实 git commit 场景能落地拦截（复制到临时仓库 hooks 测试）
    real_hook = Path(__file__).resolve().parent.parent / ".git" / "hooks" / "pre-commit"
    assert real_hook.exists()
    demo_hook = repo / ".git" / "hooks" / "pre-commit"
    # 修改脚本调用路径指向工作区真实的 scripts/check_secrets.py（因临时仓库无 scripts/ 目录）
    demo_hook.write_text(
        f"#!/bin/sh\nexec \"{Path(sys.executable).as_posix()}\" \"{script_path.as_posix()}\" --root \"{repo.as_posix()}\" --staged\n",
        encoding="utf-8",
        newline="\n",
    )
    if os.name != "nt":
        os.chmod(demo_hook, 0o755)
    commit_blocked = subprocess.run(
        ["git", "commit", "-m", "should be blocked by pre-commit"],
        cwd=repo,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    assert commit_blocked.returncode != 0
    assert "bare_proxy_credentials" in (commit_blocked.stderr + commit_blocked.stdout)

    # 清除暂存区坏文件后再测敏感路径拦截（如 config/sub/accounts.json、credentials.json）
    subprocess.run(["git", "rm", "-f", "--cached", "bypass.py"], cwd=repo, check=True, capture_output=True)
    (repo / "config" / "sub").mkdir()
    (repo / "config" / "sub" / "accounts.json").write_text("{}", encoding="utf-8")
    subprocess.run(["git", "add", "-f", "config/sub/accounts.json"], cwd=repo, check=True)
    sub_catch = subprocess.run(
        [sys.executable, str(script_path), "--root", str(repo), "--staged"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    assert sub_catch.returncode == 1
    assert "forbidden_config_json" in sub_catch.stderr

    # 测试 gflow-pool doctor 默认脱敏家目录路径 vs --show-raw-paths 输出真实路径
    raw_home_bin = "C:\\" + "Users\\" + "AlicePrivate\\bin\\gflow.exe"
    monkeypatch.setattr("gflow_pool.cli.resolve_gflow_bin", lambda: raw_home_bin)
    monkeypatch.setattr("gflow_pool.cli.resolve_ffmpeg", lambda: "C:\\" + "Users\\" + "AlicePrivate\\bin\\ffmpeg.exe")
    capsys.readouterr()

    assert cli_main(["doctor", "--config", str(repo / "config" / "accounts.example.json")]) == 0
    out_masked = json.loads(capsys.readouterr().out)
    assert "AlicePrivate" not in out_masked["gflow_bin"]
    assert "AlicePrivate" not in out_masked["ffmpeg_bin"]
    assert "~\\bin\\gflow.exe" in out_masked["gflow_bin"]

    assert cli_main(["doctor", "--show-raw-paths", "--config", str(repo / "config" / "accounts.example.json")]) == 0
    out_raw = json.loads(capsys.readouterr().out)
    assert out_raw["gflow_bin"] == raw_home_bin


def test_check_secrets_git_mv_rename_staged(tmp_path: Path):
    repo = tmp_path / "rename_repo"
    repo.mkdir()
    subprocess.run(["git", "init"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "tester"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.email", "tester@example.com"], cwd=repo, check=True)

    # 先提交一个多行干净文件（保证重命名并追加1行秘密后仍触发 Git R 重命名状态而非 D+A）
    clean_lines = "\n".join(f"line {i}: safe documentation content" for i in range(1, 15)) + "\n"
    orig_file = repo / "notes_before.txt"
    orig_file.write_text(clean_lines, encoding="utf-8")
    subprocess.run(["git", "add", "notes_before.txt"], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-m", "init clean file"], cwd=repo, check=True, capture_output=True)

    renamed_file = repo / "notes_after.txt"
    subprocess.run(["git", "mv", "notes_before.txt", "notes_after.txt"], cwd=repo, check=True)
    renamed_file.write_text(
        clean_lines + "proxy=http://" + "u1:p/ss=123" + "@10.20.30.40:8080\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "add", "notes_after.txt"], cwd=repo, check=True)

    name_status = subprocess.run(
        ["git", "diff", "--cached", "--name-status"],
        cwd=repo,
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    assert name_status.startswith("R"), f"期望 Git 识别为 R 重命名状态，实际: {name_status}"

    script_path = Path(__file__).resolve().parent.parent / "scripts" / "check_secrets.py"
    staged_catch = subprocess.run(
        [sys.executable, str(script_path), "--root", str(repo), "--staged"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    assert staged_catch.returncode == 1
    assert "proxy_credentials" in staged_catch.stderr

    # 再挂上真实 pre-commit hook 验证 git commit 拦截重命名泄露
    demo_hook = repo / ".git" / "hooks" / "pre-commit"
    demo_hook.write_text(
        f"#!/bin/sh\nexec \"{Path(sys.executable).as_posix()}\" \"{script_path.as_posix()}\" --root \"{repo.as_posix()}\" --staged\n",
        encoding="utf-8",
        newline="\n",
    )
    if os.name != "nt":
        os.chmod(demo_hook, 0o755)
    blocked_commit = subprocess.run(
        ["git", "commit", "-m", "try commit renamed leak"],
        cwd=repo,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    assert blocked_commit.returncode != 0
    assert "proxy_credentials" in (blocked_commit.stderr + blocked_commit.stdout)


def test_gitignore_blocks_sensitive_artifacts():
    repo_root = Path(__file__).resolve().parent.parent
    must_ignore = [
        "config/accounts.local.json",
        "config/sub/accounts.json",
        "nested/accounts.json",
        "sub/accounts.local.yaml",
        "foo.local.json",
        "config/prod.json",
        "client_secret.json",
        "credentials.json",
        ".pool_local.key",
        "pool_state.db",
        "pool_state.Db",
        "pool_state.DB",
        "pool_state.db-wal",
        "pool.sqlite",
        "pool.sqlite3",
        "app.log",
        "logs/runner.txt",
        "debug.png",
        "debug.Png",
        "screenshots/frame.webp",
        "clip.mp4",
        "clip.mov",
        "clip.webm",
        "chrome_profile_01/Default/Cookies",
        "chrome-data/state",
        "user_data/Default",
        "storage_state.json",
        "my_storage_state.json",
        "auth_google.json",
        "session_01.json",
        "cookies.json",
        "cookies.txt",
        ".tmp_asm_merged/seg_000.mp4",
    ]
    for path in must_ignore:
        res = subprocess.run(
            ["git", "check-ignore", "--no-index", "-q", path],
            cwd=repo_root,
        )
        assert res.returncode == 0, f".gitignore 未拦截敏感路径: {path}"

    res_example = subprocess.run(
        ["git", "check-ignore", "--no-index", "-q", "config/accounts.example.json"],
        cwd=repo_root,
    )
    assert res_example.returncode == 1


def test_multiprocess_concurrent_acquire_and_missing_key_safety(tmp_path: Path):
    db_file = tmp_path / "pool_mp.db"
    store = PoolStore(db_file)
    raw_proxy = _sample_secret_proxy()
    store.sync_accounts(
        [
            AccountConfig(name="mp-1", profile="p_mp1", lanes=[LaneType.VIDEO_GEN], proxy=raw_proxy, initial_credits=5000),
            AccountConfig(name="mp-2", profile="p_mp2", lanes=[LaneType.VIDEO_GEN], proxy="", initial_credits=5000),
        ]
    )

    # 双进程同时调用 acquire_slot，必须互不抢锁拿到两个不同槽位
    code = (
        "import sys; "
        "from gflow_pool.models import LaneType; "
        "from gflow_pool.store import PoolStore; "
        f"s = PoolStore(r'{db_file}'); "
        "slot = s.acquire_slot(LaneType.VIDEO_GEN, min_credits=10); "
        "print(slot.name if slot else 'NONE')"
    )
    p1 = subprocess.Popen([sys.executable, "-c", code], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    p2 = subprocess.Popen([sys.executable, "-c", code], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    o1, e1 = p1.communicate(timeout=10)
    o2, e2 = p2.communicate(timeout=10)
    assert p1.returncode == 0, e1
    assert p2.returncode == 0, e2
    acquired = {o1.strip(), o2.strip()}
    assert acquired == {"mp-1", "mp-2"}

    # 模拟 SQLite 被跨机拷贝（丢失 .pool_local.key）：绝不泄露原文也不返回密文当代理
    copied_dir = tmp_path / "copied"
    copied_dir.mkdir()
    copied_db = copied_dir / "pool_mp.db"
    copied_db.write_bytes(db_file.read_bytes())
    copied_store = PoolStore(copied_db)  # 生成全新无关密钥
    copied_slots = {s.name: s for s in copied_store.list_slots()}
    assert copied_slots["mp-1"].proxy == ""  # HMAC 校验失败安全降级，绝不透出明文或密文

