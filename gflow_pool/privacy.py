"""隐私脱敏与开源防泄露静态扫描核心引擎（纯标准库实现，零外部依赖）。"""

from __future__ import annotations

import fnmatch
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit, urlunsplit

SAFE_EMAIL_DOMAINS = frozenset(
    {
        "example.com",
        "example.org",
        "example.net",
        "noreply.github.com",
        "users.noreply.github.com",
    }
)

_URL_USERINFO_RE = re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://)([^\s/?#\"'<>]+)@")
_BARE_PROXY_CRED_RE = re.compile(r"^([^\s/@\"'<>:]+:[^\s/@\"'<>]+)@([^\s/@\"'<>]+)$")

_QUOTED_HEADER_RE = re.compile(
    r"(?i)(['\"]?(?:set-cookie|cookie|authorization|proxy-authorization|x-auth-token|x-api-key)['\"]?\s*[:=]\s*)(?:\"[^\"\r\n]*\"|'[^'\r\n]*')"
)
_LINE_HEADER_RE = re.compile(
    r"(?i)\b(set-cookie|cookie|authorization|proxy-authorization|x-auth-token|x-api-key)\s*:\s*[^\r\n]+"
)
_BEARER_RE = re.compile(r"(?i)\b(bearer)\s+[A-Za-z0-9._~+/=-]{6,}")
_TOKEN_PATTERNS = (
    re.compile(r"ya29\.[A-Za-z0-9._\-]{10,}"),
    re.compile(r"1//[A-Za-z0-9._\-]{10,}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9_]{16,}"),
    re.compile(r"AIza[0-9A-Za-z\-_]{20,}"),
    re.compile(r"sk-(?:proj-)?[A-Za-z0-9\-_]{16,}"),
)

_WIN_HOME_RE = re.compile(
    r"(?i)[A-Za-z]:(?:\\\\|[\\/])Users(?:\\\\|[\\/])(?![<*{(\[])[^\\/\s\"'<>:;()\[\]]+"
)
_MAC_HOME_RE = re.compile(r"(?<![A-Za-z0-9_:])/Users/(?![<*{(\[])[^/\s\"'<>:;()\[\]]+")
_LINUX_HOME_RE = re.compile(r"(?<![A-Za-z0-9_:])/home/(?![<*{(\[])[^/\s\"'<>:;()\[\]]+")

_EMAIL_RE = re.compile(r"(?<![:/\w*])([A-Za-z0-9._%+\-]+)@([A-Za-z0-9.\-]+\.[A-Za-z]{2,})")

# 动态拼接高危隐私字段名，避免规则自身在源码中引入字面量
_FORBIDDEN_PRIVATE_FIELD = "profile_" + "owner"

_SCAN_HEADER_RE = re.compile(
    r"(?i)(?:^|[\s\"'{\[,])(set-cookie|cookie|authorization|proxy-authorization|x-auth-token|x-api-key)\s*[:=]\s*(\"[^\"\r\n]+\"|'[^'\r\n]+'|[^\s,;}\]\r\n]+)"
)

_FORBIDDEN_PATH_GLOBS = (
    "**/accounts.local.*",
    "accounts.local.*",
    "**/*.local.json",
    "*.local.json",
    "*.db",
    "*.db-*",
    "*.sqlite",
    "*.sqlite*",
    "*.sqlite3",
    "*.sqlite3*",
    "*.log",
    "*.log.*",
    ".env",
    ".env.*",
    "*.pem",
    "*.key",
    "*.p12",
    "*.pfx",
    "*storage_state*.json",
    "auth*.json",
    "session*.json",
    "*cookies*",
    "*.png",
    "*.jpg",
    "*.jpeg",
    "*.webp",
    "*.mp4",
    "*.mov",
    "*.webm",
)

_FORBIDDEN_DIR_PREFIXES = (
    "chrome_profile",
    "chrome-data",
    "user_data",
    "profiles",
    "profile_",
    ".tmp_asm_",
    "logs",
    "screenshots",
)

_ALLOWED_SENSITIVE_FILES = frozenset(
    {
        "config/accounts.example.json",
        ".env.example",
    }
)


@dataclass(frozen=True)
class SecretFinding:
    """静态隐私扫描命中记录。"""

    path: str
    line: int
    rule: str
    detail: str


def mask_proxy_url(proxy: str | None) -> str:
    """对含账密的代理 URL 掩码为 ``scheme://***:***@host:port``，无账密地址原样保留。"""
    if proxy is None:
        return ""
    raw = str(proxy).strip()
    if not raw:
        return ""

    if "://" in raw:
        try:
            parsed = urlsplit(raw)
        except ValueError:
            return _URL_USERINFO_RE.sub(r"\1***:***@", raw)

        if "@" in parsed.netloc:
            host_part = parsed.netloc.rsplit("@", 1)[-1]
            masked_netloc = f"***:***@{host_part}"
            return urlunsplit((parsed.scheme, masked_netloc, parsed.path, parsed.query, parsed.fragment))
        return raw

    bare = _BARE_PROXY_CRED_RE.match(raw)
    if bare:
        return f"***:***@{bare.group(2)}"
    return raw


def _redact_email_match(match: re.Match[str]) -> str:
    local, domain = match.group(1), match.group(2).lower()
    if domain in SAFE_EMAIL_DOMAINS:
        return match.group(0)
    if local.lower() == "git" and domain == "github.com":
        return match.group(0)
    if local.startswith("***"):
        return match.group(0)
    return "[REDACTED_EMAIL]"


def redact_secrets(text: str | None) -> str:
    """清洗报错或日志中的代理账密、Bearer/OAuth Token、Cookie/Authorization 头、真实邮箱与本地家目录路径。"""
    if text is None:
        return ""
    out = str(text)
    if not out:
        return ""

    out = _URL_USERINFO_RE.sub(r"\1***:***@", out)
    out = _QUOTED_HEADER_RE.sub(r'\1"[REDACTED]"', out)
    out = _LINE_HEADER_RE.sub(r"\1: [REDACTED]", out)
    out = _BEARER_RE.sub(r"\1 [REDACTED]", out)
    for pat in _TOKEN_PATTERNS:
        out = pat.sub("[REDACTED_TOKEN]", out)

    out = _WIN_HOME_RE.sub("~", out)
    out = _MAC_HOME_RE.sub("~", out)
    out = _LINUX_HOME_RE.sub("~", out)
    out = _EMAIL_RE.sub(_redact_email_match, out)
    return out


def sanitize_meta(value: Any, key_hint: str = "") -> Any:
    """递归对结构化元信息（如 ``attempt_history``）中的敏感字段做脱敏处理。"""
    if isinstance(value, dict):
        return {k: sanitize_meta(v, key_hint=str(k)) for k, v in value.items()}
    if isinstance(value, list):
        return [sanitize_meta(item, key_hint=key_hint) for item in value]
    if isinstance(value, str):
        if key_hint.lower() == "proxy":
            return mask_proxy_url(value)
        return redact_secrets(value)
    return value


def _is_forbidden_path(rel_posix: str) -> str | None:
    norm = rel_posix.lstrip("./")
    low = norm.lower()
    if low in _ALLOWED_SENSITIVE_FILES:
        return None

    parts = low.split("/")
    filename = parts[-1]

    # config/*.json 仅允许 config/accounts.example.json
    if len(parts) == 2 and parts[0] == "config" and filename.endswith(".json"):
        return "forbidden_config_json"

    for seg in parts[:-1]:
        if any(seg == p or seg.startswith(p) for p in _FORBIDDEN_DIR_PREFIXES):
            return "forbidden_private_dir"

    for pattern in _FORBIDDEN_PATH_GLOBS:
        pat_low = pattern.lower()
        if fnmatch.fnmatch(low, pat_low) or fnmatch.fnmatch(filename, pat_low):
            return f"forbidden_file_pattern:{pattern}"

    return None


def _is_placeholder_value(val: str) -> bool:
    cleaned = val.strip().strip("\"'")
    if not cleaned:
        return True
    upper = cleaned.upper()
    if upper.startswith("[REDACTED") or (cleaned.startswith("<") and cleaned.endswith(">")):
        return True
    if cleaned in {"***", "***:***", "null", "None", "none"}:
        return True
    return False


def scan_text_content(rel_posix: str, content: str) -> list[SecretFinding]:
    """扫描单个文本内容中的潜在隐私与凭证泄露。"""
    findings: list[SecretFinding] = []
    for lineno, line in enumerate(content.splitlines(), start=1):
        for m in _URL_USERINFO_RE.finditer(line):
            userinfo = m.group(2)
            if userinfo in {"***:***", "***"} or ("<" in userinfo and ">" in userinfo):
                continue
            findings.append(
                SecretFinding(
                    path=rel_posix,
                    line=lineno,
                    rule="proxy_credentials",
                    detail=f"检测到含明文账密的 URL: {mask_proxy_url(m.group(0))}",
                )
            )

        for m in _SCAN_HEADER_RE.finditer(line):
            val = m.group(2)
            if _is_placeholder_value(val):
                continue
            findings.append(
                SecretFinding(
                    path=rel_posix,
                    line=lineno,
                    rule="cookie_or_auth_header",
                    detail=f"检测到未脱敏请求头/凭证字段 {m.group(1)}",
                )
            )

        for m in _BEARER_RE.finditer(line):
            token_val = m.group(0).split(None, 1)[1]
            if _is_placeholder_value(token_val):
                continue
            findings.append(
                SecretFinding(
                    path=rel_posix,
                    line=lineno,
                    rule="bearer_token",
                    detail="检测到未脱敏 Bearer Token",
                )
            )

        for pat in _TOKEN_PATTERNS:
            if pat.search(line):
                findings.append(
                    SecretFinding(
                        path=rel_posix,
                        line=lineno,
                        rule="api_or_oauth_token",
                        detail="检测到高危 OAuth / API Token 模式",
                    )
                )

        if _WIN_HOME_RE.search(line) or _MAC_HOME_RE.search(line) or _LINUX_HOME_RE.search(line):
            findings.append(
                SecretFinding(
                    path=rel_posix,
                    line=lineno,
                    rule="local_home_path",
                    detail="检测到包含本机用户名的本地家目录路径",
                )
            )

        for m in _EMAIL_RE.finditer(line):
            local, domain = m.group(1), m.group(2).lower()
            if domain in SAFE_EMAIL_DOMAINS:
                continue
            if local.lower() == "git" and domain == "github.com":
                continue
            if local.startswith("***"):
                continue
            findings.append(
                SecretFinding(
                    path=rel_posix,
                    line=lineno,
                    rule="real_email",
                    detail=f"检测到非白名单邮箱域名 (@{domain})",
                )
            )

        if _FORBIDDEN_PRIVATE_FIELD in line:
            findings.append(
                SecretFinding(
                    path=rel_posix,
                    line=lineno,
                    rule="forbidden_private_field",
                    detail="检测到禁止入库的账号归属字段",
                )
            )

    return findings


def _git_null_list(repo_root: Path, args: list[str]) -> list[str]:
    proc = subprocess.run(
        ["git", *args],
        cwd=str(repo_root),
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        return []
    return [p for p in proc.stdout.decode("utf-8", errors="replace").split("\x00") if p]


def _git_show_blob(repo_root: Path, rel_posix: str) -> bytes | None:
    proc = subprocess.run(
        ["git", "show", f":{rel_posix}"],
        cwd=str(repo_root),
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        return None
    return proc.stdout


def _scan_bytes(rel_posix: str, raw: bytes) -> list[SecretFinding]:
    findings: list[SecretFinding] = []
    bad_path_rule = _is_forbidden_path(rel_posix)
    if bad_path_rule:
        findings.append(
            SecretFinding(
                path=rel_posix,
                line=0,
                rule=bad_path_rule,
                detail=f"禁止跟踪或提交的敏感/本地文件路径: {rel_posix}",
            )
        )
    # 二进制文件跳过文本正则扫描，防止编码噪声误报
    if b"\x00" in raw[:4096]:
        return findings
    text = raw.decode("utf-8", errors="replace")
    findings.extend(scan_text_content(rel_posix, text))
    return findings


def scan_repo_secrets(
    repo_root: str | Path,
    explicit_files: list[str] | None = None,
) -> tuple[int, list[SecretFinding]]:
    """扫描 Git 已跟踪文件与暂存区内容（或显式文件列表）中的敏感信息泄露风险。"""
    root = Path(repo_root).resolve()
    findings: list[SecretFinding] = []
    scanned = 0

    if explicit_files is not None:
        for item in explicit_files:
            p = Path(item)
            abs_p = p if p.is_absolute() else (root / p)
            try:
                rel = abs_p.resolve().relative_to(root).as_posix()
            except ValueError:
                rel = p.as_posix()
            if not abs_p.is_file():
                continue
            scanned += 1
            findings.extend(_scan_bytes(rel, abs_p.read_bytes()))
        return scanned, findings

    tracked = _git_null_list(root, ["ls-files", "-z"])
    staged = _git_null_list(root, ["diff", "--cached", "--name-only", "--diff-filter=ACM", "-z"])
    staged_set = set(staged)
    all_paths = sorted(set(tracked) | staged_set)

    if not all_paths and not (root / ".git").exists():
        raise RuntimeError(f"目标目录不是 Git 仓库且未指定扫描文件: {root}")

    for rel in all_paths:
        staged_blob: bytes | None = None
        if rel in staged_set:
            staged_blob = _git_show_blob(root, rel)
            if staged_blob is not None:
                scanned += 1
                findings.extend(_scan_bytes(rel, staged_blob))

        disk_file = root / rel
        if disk_file.is_file():
            disk_bytes = disk_file.read_bytes()
            if staged_blob is None or disk_bytes != staged_blob:
                scanned += 1
                findings.extend(_scan_bytes(rel, disk_bytes))

    return scanned, findings
