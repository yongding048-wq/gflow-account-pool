"""gflow CLI 隔离执行器：按槽位注入 profile 与代理环境，并精准分类各种拦截/风控信号。"""

from __future__ import annotations

import json
import logging
import os
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from .models import SlotState
from .privacy import redact_secrets

logger = logging.getLogger(__name__)


def _tail(text: str, limit: int = 350) -> str:
    """先全量脱敏再截取尾部报错片段，避免截断半截凭证漏出。"""
    cleaned = redact_secrets(text)
    return cleaned[-limit:] if len(cleaned) > limit else cleaned


class SlotAuthError(RuntimeError):
    """账号掉登录、遇人机验证或未点击一次性上传确认协议（exit 46），需人工处理一次。"""


class SlotRateLimitError(RuntimeError):
    """触发 429 限流、临时排队拥塞或短暂网络异常，适合冷却当前号并换号重试。"""


class BudgetRejectedError(RuntimeError):
    """gflow 前置报价超出 max_credits 上限（exit 45），未扣任何积分，不应重试别的号。"""


@dataclass
class RunResult:
    files: list[str]
    credits_charged: int = 0
    raw: dict = None  # type: ignore[assignment]


class GflowExecutor(Protocol):
    def run_image(
        self,
        slot: SlotState,
        prompt: str,
        model: str,
        aspect: str,
        count: int,
        reference_images: list[str] | None,
        project: str | None,
        out_dir: str | None,
    ) -> RunResult: ...

    def run_video(
        self,
        slot: SlotState,
        prompt: str,
        mode: str,
        model: str,
        aspect: str,
        duration: int,
        resolution: str | None,
        count: int,
        max_credits: int,
        reference_images: list[str] | None,
        initial_frame: str | None,
        end_frame: str | None,
        project: str | None,
        out_dir: str | None,
    ) -> RunResult: ...

    def run_video_edit(
        self,
        slot: SlotState,
        source: str,
        prompt: str,
        reference_images: list[str] | None,
        model: str,
        aspect: str | None,
        resolution: str | None,
        count: int,
        max_credits: int,
        project: str | None,
        out_file: str | None,
    ) -> RunResult: ...

    def probe_credits(self, slot: SlotState) -> int | None: ...


def resolve_gflow_bin(explicit: str | None = None) -> str:
    if explicit and Path(explicit).exists():
        return explicit
    found = shutil.which("gflow") or shutil.which("gflow.exe")
    if found:
        return found
    home_bin = Path.home() / ".local" / "bin" / ("gflow.exe" if os.name == "nt" else "gflow")
    if home_bin.exists():
        return str(home_bin)
    return "gflow"


class SubprocessGflowExecutor:
    """真正调用本机已安装的 ffroliva/gflow-cli，实现 Google Flow 多账号槽位隔离执行。"""

    def __init__(self, gflow_bin: str | None = None, timeout_sec: int = 600):
        self.gflow_bin = resolve_gflow_bin(gflow_bin)
        self.timeout_sec = timeout_sec
        self.last_probe_error: str | None = None

    @staticmethod
    def _build_env(slot: SlotState) -> dict[str, str]:
        env = dict(os.environ)
        env["GFLOW_CLI_PROFILE"] = slot.profile
        if slot.proxy:
            env["GFLOW_CLI_BROWSER_PROXY"] = slot.proxy
        else:
            env.pop("GFLOW_CLI_BROWSER_PROXY", None)
        if slot.agent_centric_allowed:
            env["GFLOW_CLI_AGENT_CENTRIC_COMPOSER"] = "1"
        else:
            env.setdefault("GFLOW_CLI_AGENT_CENTRIC_COMPOSER", "0")
        return env

    def _exec(self, slot: SlotState, args: list[str]) -> dict:
        cmd = [self.gflow_bin, *args]
        try:
            proc = subprocess.run(
                cmd,
                env=self._build_env(slot),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=self.timeout_sec,
            )
        except subprocess.TimeoutExpired as exc:
            out_s = exc.stdout.decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
            err_s = exc.stderr.decode("utf-8", errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
            tail = _tail(f"{out_s}\n{err_s}".strip(), 300)
            raise SlotRateLimitError(
                redact_secrets(f"账号 [{slot.name}] gflow CLI 执行超时 ({self.timeout_sec}s): {tail}")
            ) from None
        except OSError as exc:
            raise RuntimeError(redact_secrets(f"调用 gflow CLI 失败: {exc}")) from None

        stdout = (proc.stdout or "").strip()
        stderr = (proc.stderr or "").strip()
        combined = f"{stdout}\n{stderr}".strip()

        if proc.returncode == 45:
            raise BudgetRejectedError(redact_secrets(f"报价超出预算上限 (exit 45，未扣费): {_tail(combined, 300)}"))

        if proc.returncode in (38, 46):
            raise SlotAuthError(
                redact_secrets(f"账号 [{slot.name}] 需人工交互授权/登录校验 (exit {proc.returncode}): {_tail(combined, 350)}")
            )

        if proc.returncode != 0:
            low = combined.lower()
            tail = _tail(combined, 350)
            if any(k in low for k in ("sign in", "login", "auth", "expired", "consent", "no profile")):
                raise SlotAuthError(redact_secrets(f"账号 [{slot.name}] 登录态失效: {tail}"))
            if any(k in low for k in ("429", "rate limit", "throttle", "captcha", "unusual activity", "profilelocked", "timeout")):
                raise SlotRateLimitError(redact_secrets(f"账号 [{slot.name}] 触发限流/锁/风控: {tail}"))
            if proc.returncode == 11 and "agent_centric_composer" in low:
                raise SlotRateLimitError(redact_secrets(f"账号 [{slot.name}] 未开启 agentic 开关 (exit 11): {tail}"))
            raise SlotRateLimitError(redact_secrets(f"账号 [{slot.name}] 调用失败 (exit {proc.returncode}): {tail}"))

        j_start = stdout.find("{")
        if j_start < 0:
            raise RuntimeError(redact_secrets(f"gflow 返回非 JSON 输出: {_tail(combined, 300)}"))
        try:
            return json.loads(stdout[j_start:])
        except json.JSONDecodeError as exc:
            raise RuntimeError(redact_secrets(f"gflow 返回非法 JSON ({exc.msg}): {_tail(stdout, 300)}")) from None

    @staticmethod
    def _extract_files(data: dict) -> list[str]:
        files: list[str] = []
        for k in ("files",):
            if isinstance(data.get(k), list):
                files.extend(str(x) for x in data[k] if x)
        for item in data.get("images") or data.get("videos") or []:
            if isinstance(item, dict) and item.get("local_path"):
                files.append(str(item["local_path"]))
        for k in ("file", "path", "out_file"):
            if data.get(k):
                files.append(str(data[k]))
        seen: list[str] = []
        for f in files:
            if f not in seen:
                seen.append(f)
        return seen

    def run_image(
        self,
        slot: SlotState,
        prompt: str,
        model: str = "nano2",
        aspect: str = "9:16",
        count: int = 1,
        reference_images: list[str] | None = None,
        project: str | None = None,
        out_dir: str | None = None,
    ) -> RunResult:
        args = [
            "image", "generate", prompt,
            "--profile", slot.profile,
            "--model", model,
            "--aspect", aspect,
            "--count", str(count),
            "--json",
        ]
        for ref in reference_images or []:
            args.extend(["--ref", ref])
        if project:
            args.extend(["--project", project])
        if out_dir:
            args.extend(["--out-dir", out_dir])
        data = self._exec(slot, args)
        return RunResult(
            files=self._extract_files(data),
            credits_charged=int(data.get("credits_charged") or 0),
            raw=data,
        )

    def run_video(
        self,
        slot: SlotState,
        prompt: str,
        mode: str = "t2v",
        model: str = "omni-1.2-flash",
        aspect: str = "9:16",
        duration: int = 8,
        resolution: str | None = "720p",
        count: int = 1,
        max_credits: int = 120,
        reference_images: list[str] | None = None,
        initial_frame: str | None = None,
        end_frame: str | None = None,
        project: str | None = None,
        out_dir: str | None = None,
    ) -> RunResult:
        sub = mode if mode in ("t2v", "i2v", "r2v") else "generate"
        args = [
            "video", sub, prompt,
            "--profile", slot.profile,
            "--model", model,
            "--aspect", aspect,
            "--count", str(count),
            "--max-credits", str(min(max_credits, slot.max_credits_per_task)),
            "--json",
        ]
        if duration:
            args.extend(["--duration", str(duration)])
        if resolution:
            args.extend(["--resolution", resolution])
        for ref in reference_images or []:
            args.extend(["--ref", ref])
        if initial_frame:
            args.extend(["--initial-frame", initial_frame])
        if end_frame:
            args.extend(["--end-frame", end_frame])
        if project:
            args.extend(["--project", project])
        if out_dir:
            args.extend(["--out-dir", out_dir])
        data = self._exec(slot, args)
        return RunResult(
            files=self._extract_files(data),
            credits_charged=int(data.get("credits_charged") or 0),
            raw=data,
        )

    def run_video_edit(
        self,
        slot: SlotState,
        source: str,
        prompt: str,
        reference_images: list[str] | None = None,
        model: str = "omni-1.2-flash",
        aspect: str | None = "9:16",
        resolution: str | None = "720p",
        count: int = 1,
        max_credits: int = 150,
        project: str | None = None,
        out_file: str | None = None,
    ) -> RunResult:
        args = [
            "video", "edit", source, prompt,
            "--profile", slot.profile,
            "--model", model,
            "--count", str(count),
            "--max-credits", str(min(max_credits, slot.max_credits_per_task)),
            "--json",
        ]
        if aspect:
            args.extend(["--aspect", aspect])
        if resolution:
            args.extend(["--resolution", resolution])
        for ref in reference_images or []:
            args.extend(["--ref", ref])
        if project:
            args.extend(["--project", project])
        if out_file:
            args.extend(["--out-file", out_file])
        data = self._exec(slot, args)
        return RunResult(
            files=self._extract_files(data),
            credits_charged=int(data.get("credits_charged") or 0),
            raw=data,
        )

    def probe_credits(self, slot: SlotState) -> int | None:
        self.last_probe_error = None
        try:
            data = self._exec(slot, ["credits", "user", "--profile", slot.profile, "--json"])
            if data.get("credits") is not None:
                return int(data["credits"])
            self.last_probe_error = redact_secrets(f"账号 [{slot.name}] 未返回 credits 字段")
            logger.warning("%s", self.last_probe_error)
            return None
        except Exception as exc:
            safe_err = redact_secrets(str(exc))
            self.last_probe_error = safe_err
            logger.warning("探测账号 [%s] 剩余积分失败: %s", slot.name, safe_err)
            return None
