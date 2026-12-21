"""隐私脱敏与开源防泄露静态扫描核心引擎（纯标准库实现，零外部依赖）。"""

from __future__ import annotations

import fnmatch
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any

SAFE_EMAIL_DOMAINS = frozenset(
    {
        "example.com",
        "example.org",
        "example.net",
        "noreply.github.com",
        "users.noreply.github.com",
    }
)

# 含账密 URL：允许凭据段内含 ? / # / / / = / 常见逗号，仅在疑似 ",key=value" 参数分隔前断开以防跨逗号误伤
_URL_USERINFO_RE = re.compile(
    r"([a-zA-Z][a-zA-Z0-9+.-]*://)([^\s/:?#,;\"'<>@=]+(?::(?:[^\s,;\r\n\"'<>]|,(?![A-Za-z_][A-Za-z0-9_]*=))+)?)@([A-Za-z0-9.\-\[\]:]+)"
)
_BARE_PROXY_CRED_RE = re.compile(
    r"^([A-Za-z0-9._%+\-]+):([^\s@;\"'<>]+)@([A-Za-z0-9.\-]+(?::\d{2,5})?|\[[0-9A-Fa-f:]+\](?::\d{2,5})?)$"
)
_TEXT_BARE_PROXY_RE = re.compile(
    r"(?<![A-Za-z0-9._%+\-*/:])([A-Za-z0-9._%+\-]+):(?!//)([^\s/@,;\"'<>]+)@([A-Za-z0-9.\-]+:\d{2,5}|\[[0-9A-Fa-f:]+\]:\d{2,5})(?=$|[\s,;\"'<>)/])"
)

_QUOTED_HEADER_RE = re.compile(
    r"(?i)(['\"]?(?:set-cookie|cookie|authorization|proxy-authorization|x-auth-token|x-api-key)['\"]?\s*[:=]\s*)(?:\"([^\"\r\n]*)\"|'([^'\r\n]*)')"
)
_LINE_HEADER_RE = re.compile(
    r"(?i)(?:(?<=^)|(?<=[\s,{\[;]))(set-cookie|cookie|authorization|proxy-authorization|x-auth-token|x-api-key)\s*([:=])\s*([^\r\n}\]]+)"
)
_GOOGLE_COOKIE_KV_RE = re.compile(
    r"(?i)\b(__Secure-(?:1|3)PSID(?:TS|CC)?|__Secure-(?:1|3)PAPISID|SAPISID|APISID|HSID|SSID|SIDCC)\s*=\s*([^\s;,'\"<>}{]+)"
)
_SENSITIVE_KV_FIELD_RE = re.compile(
    r"(?i)(['\"]?(?:access_token|refresh_token|session_id|id_token|client_secret)['\"]?\s*[:=]\s*)(?:\"([^\"\r\n]*)\"|'([^'\r\n]*)'|([^\s,;}\]\r\n]+))"
)
_BEARER_RE = re.compile(r"(?i)\b(bearer)\s+([A-Za-z0-9._~+/=-]{8,})")
_BEARER_DOC_WORDS = frozenset(
    {
        "tokens",
        "token",
        "authentication",
        "authorization",
        "credentials",
        "headers",
        "header",
        "scheme",
        "schemes",
    }
)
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

# 不使用 \w 负向后瞻，避免中文字符或冒号紧连邮箱时漏脱敏
_EMAIL_RE = re.compile(
    r"(?<![A-Za-z0-9._%+\-*])([A-Za-z0-9._%+\-]+)@([A-Za-z0-9.\-]+\.[A-Za-z]{2,})(?![A-Za-z0-9.\-])"
)

# 动态拼接高危隐私字段名，避免规则自身在源码中引入字面量
_FORBIDDEN_PRIVATE_FIELD = "profile_" + "owner"

_SCAN_HEADER_RE = re.compile(
    r"(?i)(?:^|[\s\"'{\[,;])(set-cookie|cookie|authorization|proxy-authorization|x-auth-token|x-api-key)\s*[:=]\s*(\"[^\"\r\n]+\"|'[^'\r\n]+'|[^\r\n,;}\]]+)"
)

_FORBIDDEN_PATH_GLOBS = (
    "**/accounts.local.*",
    "accounts.local.*",
    "**/accounts.json",
    "accounts.json",
    "**/*.local.json",
    "*.local.json",
    "*secret*.json",
    "credentials*.json",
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
    ".pool_local.key",
    "*.pem",
    "*.key",
    "*.p12",
    "*.pfx",
    "*storage_state*.json",
    "storage_state*.json",
    "auth*.json",
    "session*.json",
    "cookies*.json",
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


def _is_false_positive_url_cred(userinfo: str, host_after_at: str = "") -> bool:
    """仅识别长文本中的 ``https://host:port/path?key=email_local`` 回调结构，绝不放行真实代理密码。"""
    if ":" not in userinfo:
        return False
    # 指向带端口的代理节点（如 @10.20.30.40:8080）不可能是邮箱域名
    if ":" in host_after_at and not host_after_at.startswith("["):
        return False
    if host_after_at.startswith("[") and "]:" in host_after_at:
        return False

    user_part, pass_part = userinfo.split(":", 1)
    looks_like_host = (
        user_part.lower() == "localhost"
        or bool(re.match(r"^\d{1,3}(?:\.\d{1,3}){3}$", user_part))
        or bool(re.match(r"^[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)+$", user_part))
    )
    if not looks_like_host:
        return False

    # 必须同时符合 "数字端口 + 路径/查询 + key=local" 的回调特征，例如 8080/callback?email=alice 或 3000?to=alice
    return bool(re.match(r"^\d{1,5}(?:/[^\s?]*)?\?(?:[^=\s]+=&?)*[A-Za-z0-9._\-]+=[A-Za-z0-9._%+\-]+$", pass_part))


def _is_placeholder_value(val: str) -> bool:
    cleaned = val.strip().strip("\"'")
    if not cleaned:
        return True
    upper = cleaned.upper()
    if upper.startswith("[REDACTED") or (cleaned.startswith("<") and cleaned.endswith(">")):
        return True
    if cleaned in {"***", "***:***", "null", "None", "none"}:
        return True
    placeholder_prefixes = (
        "YOUR_",
        "EXAMPLE_",
        "PLACEHOLDER",
        "REPLACE_ME",
        "DUMMY_",
        "CHANGE_ME",
    )
    if any(upper.startswith(p) for p in placeholder_prefixes):
        return True
    return False


def mask_proxy_url(proxy: str | None) -> str:
    """对配置代理 URL（含密码内含 ``?/#/=/,/@``）无条件掩码为 ``scheme://***:***@host:port``，无账密原样保留。"""
    if proxy is None:
        return ""
    raw = str(proxy).strip()
    if not raw:
        return ""

    if "://" in raw:
        scheme_part, rest = raw.split("://", 1)
        if "@" in rest:
            _, host_and_tail = rest.rsplit("@", 1)
            if host_and_tail:
                return f"{scheme_part}://***:***@{host_and_tail}"
        return raw

    bare = _BARE_PROXY_CRED_RE.match(raw)
    if bare:
        return f"***:***@{bare.group(3)}"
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


def _redact_url_match(match: re.Match[str]) -> str:
    scheme_prefix, userinfo, host_part = match.group(1), match.group(2), match.group(3)
    if userinfo in {"***:***", "***"} or _is_false_positive_url_cred(userinfo, host_part):
        return match.group(0)
    return f"{scheme_prefix}***:***@{host_part}"


def redact_secrets(text: str | None) -> str:
    """清洗日志/异常中的代理账密（含裸代理与特殊符号密码）、Cookie、JSON Token、真实邮箱与家目录路径。"""
    if text is None:
        return ""
    out = str(text)
    if not out:
        return ""

    out = _URL_USERINFO_RE.sub(_redact_url_match, out)
    out = _TEXT_BARE_PROXY_RE.sub(r"***:***@\3", out)

    def _sub_quoted_header(m: re.Match[str]) -> str:
        val = m.group(2) if m.group(2) is not None else (m.group(3) or "")
        if _is_placeholder_value(val):
            return m.group(0)
        return f'{m.group(1)}"[REDACTED]"'

    out = _QUOTED_HEADER_RE.sub(_sub_quoted_header, out)

    def _sub_line_header(m: re.Match[str]) -> str:
        name, sep, val = m.group(1), m.group(2), m.group(3)
        if _is_placeholder_value(val):
            return m.group(0)
        return f"{name}{sep} [REDACTED]" if sep == ":" else f"{name}=[REDACTED]"

    out = _LINE_HEADER_RE.sub(_sub_line_header, out)

    def _sub_google_cookie(m: re.Match[str]) -> str:
        if _is_placeholder_value(m.group(2)):
            return m.group(0)
        return f"{m.group(1)}=[REDACTED_COOKIE]"

    out = _GOOGLE_COOKIE_KV_RE.sub(_sub_google_cookie, out)

    def _sub_sensitive_kv(m: re.Match[str]) -> str:
        prefix = m.group(1)
        quoted_dbl, quoted_sgl, bare_val = m.group(2), m.group(3), m.group(4)
        val = quoted_dbl if quoted_dbl is not None else (quoted_sgl if quoted_sgl is not None else (bare_val or ""))
        if _is_placeholder_value(val):
            return m.group(0)
        if quoted_dbl is not None or quoted_sgl is not None:
            return f'{prefix}"[REDACTED]"'
        return f"{prefix}[REDACTED]"

    out = _SENSITIVE_KV_FIELD_RE.sub(_sub_sensitive_kv, out)

    def _sub_bearer(m: re.Match[str]) -> str:
        val = m.group(2)
        if _is_placeholder_value(val) or val.lower() in _BEARER_DOC_WORDS:
            return m.group(0)
        return f"{m.group(1)} [REDACTED]"

    out = _BEARER_RE.sub(_sub_bearer, out)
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

    # config/**/*.json 仅允许白名单 config/accounts.example.json
    if parts[0] == "config" and filename.endswith(".json"):
        return "forbidden_config_json"

    for seg in parts[:-1]:
        if any(seg == p or seg.startswith(p) for p in _FORBIDDEN_DIR_PREFIXES):
            return "forbidden_private_dir"

    for pattern in _FORBIDDEN_PATH_GLOBS:
        pat_low = pattern.lower()
        if fnmatch.fnmatch(low, pat_low) or fnmatch.fnmatch(filename, pat_low):
            return f"forbidden_file_pattern:{pattern}"

    return None


def _decode_text_bytes(raw: bytes) -> str | None:
    """支持 UTF-8 与 UTF-16LE/BE（含无 BOM 双字节分布探测），真二进制返回 ``None``。"""
    if not raw:
        return ""
    if raw.startswith(b"\xff\xfe"):
        return raw.decode("utf-16", errors="replace")
    if raw.startswith(b"\xfe\xff"):
        return raw.decode("utf-16", errors="replace")
    if raw.startswith(b"\xef\xbb\xbf"):
        return raw.decode("utf-8-sig", errors="replace")

    if b"\x00" in raw:
        sample = raw[:4096]
        if len(sample) >= 4:
            even = sample[0::2]
            odd = sample[1::2]
            even_zeros = even.count(0) / len(even)
            odd_zeros = odd.count(0) / len(odd)
            if odd_zeros >= 0.25 and even_zeros <= 0.05:
                try:
                    decoded = raw.decode("utf-16-le")
                    if "\ufffd" not in decoded[:200]:
                        return decoded
                except UnicodeDecodeError:
                    pass
            if even_zeros >= 0.25 and odd_zeros <= 0.05:
                try:
                    decoded = raw.decode("utf-16-be")
                    if "\ufffd" not in decoded[:200]:
                        return decoded
                except UnicodeDecodeError:
                    pass
        return None

    return raw.decode("utf-8", errors="replace")


def scan_text_content(rel_posix: str, content: str) -> list[SecretFinding]:
    """扫描单个文本内容中的潜在隐私与凭证泄露。"""
    findings: list[SecretFinding] = []
    for lineno, line in enumerate(content.splitlines(), start=1):
        for m in _URL_USERINFO_RE.finditer(line):
            userinfo, host_part = m.group(2), m.group(3)
            if userinfo in {"***:***", "***"} or ("<" in userinfo and ">" in userinfo):
                continue
            if _is_false_positive_url_cred(userinfo, host_part):
                continue
            findings.append(
                SecretFinding(
                    path=rel_posix,
                    line=lineno,
                    rule="proxy_credentials",
                    detail=f"检测到含明文账密的 URL: {mask_proxy_url(m.group(0))}",
                )
            )

        for m in _TEXT_BARE_PROXY_RE.finditer(line):
            if "<" in m.group(0) and ">" in m.group(0):
                continue
            findings.append(
                SecretFinding(
                    path=rel_posix,
                    line=lineno,
                    rule="bare_proxy_credentials",
                    detail=f"检测到未脱敏裸代理口令: ***:***@{m.group(3)}",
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

        for m in _GOOGLE_COOKIE_KV_RE.finditer(line):
            if _is_placeholder_value(m.group(2)):
                continue
            findings.append(
                SecretFinding(
                    path=rel_posix,
                    line=lineno,
                    rule="google_cookie_secret",
                    detail=f"检测到原生 Google Cookie 凭证 {m.group(1)}",
                )
            )

        for m in _SENSITIVE_KV_FIELD_RE.finditer(line):
            val = m.group(2) if m.group(2) is not None else (m.group(3) if m.group(3) is not None else (m.group(4) or ""))
            if _is_placeholder_value(val):
                continue
            findings.append(
                SecretFinding(
                    path=rel_posix,
                    line=lineno,
                    rule="sensitive_token_field",
                    detail="检测到未脱敏 Token / Session 配置字段",
                )
            )

        for m in _BEARER_RE.finditer(line):
            val = m.group(2)
            if _is_placeholder_value(val) or val.lower() in _BEARER_DOC_WORDS:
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

        if _FORBIDDEN_PRIVATE_FIELD in line.lower():
            findings.append(
                SecretFinding(
                    path=rel_posix,
                    line=lineno,
                    rule="forbidden_private_field",
                    detail="检测到禁止入库的账号归属字段",
                )
            )

    return findings


def scan_file_bytes(rel_posix: str, raw: bytes) -> list[SecretFinding]:
    """检查路径黑名单并解码 UTF-8/UTF-16 字节内容执行敏感词扫描。"""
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
    text = _decode_text_bytes(raw)
    if text is None:
        return findings
    findings.extend(scan_text_content(rel_posix, text))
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


def scan_repo_secrets(
    repo_root: str | Path,
    explicit_files: list[str] | None = None,
    staged_only: bool = False,
) -> tuple[int, list[SecretFinding]]:
    """扫描 Git 已跟踪文件与暂存区（优先读取 Git 暂存索引对象 ``git show :<rel>`` 防工作区回改绕过）。"""
    root = Path(repo_root).resolve()
    has_git = (root / ".git").exists()
    staged_list = _git_null_list(root, ["diff", "--cached", "--name-only", "--diff-filter=ACMR", "-z"]) if has_git else []
    staged_set = set(staged_list)
    findings: list[SecretFinding] = []
    scanned = 0

    if staged_only:
        targets = sorted(staged_set)
        if explicit_files is not None:
            wanted = set()
            for item in explicit_files:
                p = Path(item)
                abs_p = p if p.is_absolute() else (root / p)
                try:
                    wanted.add(abs_p.resolve().relative_to(root).as_posix())
                except ValueError:
                    wanted.add(p.as_posix().lstrip("./"))
            targets = [t for t in targets if t in wanted]

        for rel in targets:
            blob = _git_show_blob(root, rel)
            if blob is not None:
                scanned += 1
                findings.extend(scan_file_bytes(rel, blob))
        return scanned, findings

    if explicit_files is not None:
        for item in explicit_files:
            p = Path(item)
            abs_p = p if p.is_absolute() else (root / p)
            try:
                rel = abs_p.resolve().relative_to(root).as_posix()
            except ValueError:
                rel = p.as_posix().lstrip("./")

            staged_blob: bytes | None = None
            if has_git and rel in staged_set:
                staged_blob = _git_show_blob(root, rel)
                if staged_blob is not None:
                    scanned += 1
                    findings.extend(scan_file_bytes(rel, staged_blob))

            if abs_p.is_file():
                disk_bytes = abs_p.read_bytes()
                if staged_blob is None or disk_bytes != staged_blob:
                    scanned += 1
                    findings.extend(scan_file_bytes(rel, disk_bytes))
        return scanned, findings

    tracked = _git_null_list(root, ["ls-files", "-z"]) if has_git else []
    all_paths = sorted(set(tracked) | staged_set)
    if not all_paths and not has_git:
        raise RuntimeError(f"目标目录不是 Git 仓库且未指定扫描文件: {root}")

    for rel in all_paths:
        staged_blob = None
        if rel in staged_set:
            staged_blob = _git_show_blob(root, rel)
            if staged_blob is not None:
                scanned += 1
                findings.extend(scan_file_bytes(rel, staged_blob))

        disk_file = root / rel
        if disk_file.is_file():
            disk_bytes = disk_file.read_bytes()
            if staged_blob is None or disk_bytes != staged_blob:
                scanned += 1
                findings.extend(scan_file_bytes(rel, disk_bytes))

    return scanned, findings
