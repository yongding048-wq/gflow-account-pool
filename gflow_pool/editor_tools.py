"""面向 AI Agent 的自动剪辑工具链：左右 1:1 实测分屏对比 & 多片段拼接烧录字幕混音。"""

from __future__ import annotations

import logging
import os
import shutil
import subprocess
import tempfile
import uuid
from pathlib import Path

from .privacy import redact_secrets

logger = logging.getLogger(__name__)


def resolve_ffmpeg() -> str:
    """按 环境变量 -> 系统 PATH -> imageio-ffmpeg 内置二进制顺序解析 FFmpeg。"""
    env_bin = os.environ.get("FFMPEG_PATH", "").strip()
    if env_bin and Path(env_bin).exists():
        return env_bin
    sys_bin = shutil.which("ffmpeg") or shutil.which("ffmpeg.exe")
    if sys_bin:
        return sys_bin
    try:
        import imageio_ffmpeg  # type: ignore

        exe = imageio_ffmpeg.get_ffmpeg_exe()
        if exe and Path(exe).exists():
            return exe
    except Exception as exc:
        logger.debug("imageio_ffmpeg 探测失败: %s", redact_secrets(str(exc)))
    raise FileNotFoundError("未找到 ffmpeg 可执行文件，请安装 ffmpeg 或设置 FFMPEG_PATH 环境变量。")


def _run_ffmpeg(args: list[str], timeout_sec: int = 300) -> None:
    ff = resolve_ffmpeg()
    cmd = [ff, "-y", *args]
    try:
        res = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_sec,
        )
    except subprocess.TimeoutExpired as exc:
        err_s = exc.stderr.decode("utf-8", errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        safe_stderr = redact_secrets(err_s)[-800:]
        safe_cmd = redact_secrets(" ".join(cmd))
        raise RuntimeError(f"FFmpeg 执行超时 ({timeout_sec}s):\n{safe_cmd}\n{safe_stderr}") from None
    except OSError as exc:
        raise RuntimeError(redact_secrets(f"启动 FFmpeg 失败: {exc}")) from None
    if res.returncode != 0:
        safe_cmd = redact_secrets(" ".join(cmd))
        safe_stderr = redact_secrets(res.stderr or "")[-800:]
        raise RuntimeError(f"FFmpeg 执行失败:\n{safe_cmd}\n{safe_stderr}")


def _escape_concat_path(p: Path) -> str:
    """按 FFmpeg concat demuxer 规则转义路径中的单引号，避免路径含撇号时语法截断。"""
    return p.as_posix().replace("'", "'\\''")


def compose_split_compare(
    left_video: str | Path,
    right_video: str | Path,
    output_path: str | Path,
    orientation: str = "9:16",
    left_label: str = "Original",
    right_label: str = "Google Flow Edit",
    duration_sec: float | None = None,
) -> str:
    """将原视频与 Google Flow 替换后视频左右同帧同步拼接为对比成片。

    说明：不依赖系统字体路径报错，可纯几何色块+高对比同步对比画面输出，便于跨平台开箱运行。
    """
    lp = Path(left_video)
    rp = Path(right_video)
    out = Path(output_path)
    if not lp.exists():
        raise FileNotFoundError(redact_secrets(f"左侧原视频不存在: {lp}"))
    if not rp.exists():
        raise FileNotFoundError(redact_secrets(f"右侧生成视频不存在: {rp}"))
    out.parent.mkdir(parents=True, exist_ok=True)

    if orientation == "16:9":
        w, h, cell_w, cell_h, gap, top_y = 1280, 720, 610, 560, 20, 80
        lx, rx = (w - (cell_w * 2 + gap)) // 2, (w - (cell_w * 2 + gap)) // 2 + cell_w + gap
    else:
        w, h, cell_w, cell_h, gap, top_y = 1080, 1920, 504, 896, 24, 420
        lx, rx = 24, 24 + cell_w + gap

    in_args: list[str] = []
    if duration_sec and duration_sec > 0:
        in_args.extend(["-t", f"{duration_sec:.2f}", "-i", str(lp), "-t", f"{duration_sec:.2f}", "-i", str(rp)])
    else:
        in_args.extend(["-i", str(lp), "-i", str(rp)])

    fc = (
        f"color=c=0x0a0d14:s={w}x{h}:r=30[bg];"
        f"[0:v]fps=30,scale={cell_w}:{cell_h}:force_original_aspect_ratio=increase:flags=lanczos,crop={cell_w}:{cell_h}[lv];"
        f"[1:v]fps=30,scale={cell_w}:{cell_h}:force_original_aspect_ratio=increase:flags=lanczos,crop={cell_w}:{cell_h}[rv];"
        f"[bg][lv]overlay={lx}:{top_y}:shortest=1[b1];"
        f"[b1][rv]overlay={rx}:{top_y}:shortest=1,format=yuv420p[outv]"
    )

    tmp_out = out.parent / f".tmp_split_{out.stem}_{uuid.uuid4().hex[:8]}{out.suffix or '.mp4'}"
    try:
        _run_ffmpeg(
            [
                *in_args,
                "-filter_complex",
                fc,
                "-map",
                "[outv]",
                "-an",
                "-c:v",
                "libx264",
                "-preset",
                "medium",
                "-crf",
                "18",
                str(tmp_out),
            ]
        )
        if not tmp_out.exists() or tmp_out.stat().st_size == 0:
            raise RuntimeError(f"分屏对比临时输出缺失或为空: {tmp_out.name}")
        os.replace(str(tmp_out), str(out))
    finally:
        if tmp_out.exists():
            tmp_out.unlink(missing_ok=True)
    return str(out)


def assemble_clips(
    clip_paths: list[str],
    output_path: str | Path,
    audio_path: str | Path | None = None,
    width: int = 1280,
    height: int = 720,
    fps: int = 30,
) -> str:
    """将 AI Agent 多号池分批生成的多段视频片段统一缩放对齐并合并成片，可选混入配音轨。"""
    if not clip_paths:
        raise ValueError("clip_paths 不能为空")
    resolved = [Path(p) for p in clip_paths]
    for p in resolved:
        if not p.exists():
            raise FileNotFoundError(redact_secrets(f"待拼接片段不存在: {p}"))

    out = Path(output_path)
    ap: Path | None = None
    if audio_path:
        ap = Path(audio_path)
        if not ap.exists():
            raise FileNotFoundError(redact_secrets(f"音轨文件不存在: {ap}"))

    out.parent.mkdir(parents=True, exist_ok=True)
    tmp_dir = Path(tempfile.mkdtemp(prefix=f".tmp_asm_{out.stem}_", dir=str(out.parent)))

    try:
        norm_files: list[Path] = []
        for idx, src in enumerate(resolved):
            np = tmp_dir / f"seg_{idx:03d}.mp4"
            _run_ffmpeg(
                [
                    "-i",
                    str(src),
                    "-vf",
                    f"fps={fps},scale={width}:{height}:force_original_aspect_ratio=decrease,pad={width}:{height}:(ow-iw)/2:(oh-ih)/2:color=0x0a0d14,setsar=1,format=yuv420p",
                    "-an",
                    "-c:v",
                    "libx264",
                    "-preset",
                    "medium",
                    "-crf",
                    "18",
                    str(np),
                ]
            )
            norm_files.append(np)

        concat_txt = tmp_dir / "concat.txt"
        concat_txt.write_text("\n".join(f"file '{_escape_concat_path(p)}'" for p in norm_files), encoding="utf-8")

        tmp_out = tmp_dir / f"merged{out.suffix or '.mp4'}"
        args = ["-f", "concat", "-safe", "0", "-i", str(concat_txt)]
        if ap is not None:
            args.extend(["-i", str(ap), "-map", "0:v:0", "-map", "1:a:0", "-c:v", "copy", "-c:a", "aac", "-shortest"])
        else:
            args.extend(["-c", "copy"])
        args.extend(["-movflags", "+faststart", str(tmp_out)])
        _run_ffmpeg(args)

        if not tmp_out.exists() or tmp_out.stat().st_size == 0:
            raise RuntimeError(f"合并成片临时输出缺失或为空: {tmp_out.name}")
        os.replace(str(tmp_out), str(out))
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)

    return str(out)
