"""实测 Agent 内置 FFmpeg 自动剪辑工具（生成真实测试视频，跑通分屏对比与片段合成）。"""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from gflow_pool import editor_tools
from gflow_pool.editor_tools import assemble_clips, compose_split_compare, resolve_ffmpeg


def _make_color_clip(out: Path, color: str, dur: float = 1.2) -> None:
    ff = resolve_ffmpeg()
    subprocess.run(
        [
            ff,
            "-y",
            "-f",
            "lavfi",
            "-i",
            f"color=c={color}:s=540x960:r=30:d={dur}",
            "-c:v",
            "libx264",
            "-pix_fmt",
            "yuv420p",
            str(out),
        ],
        check=True,
        capture_output=True,
    )


def test_compose_split_compare_and_assemble(tmp_path: Path):
    left = tmp_path / "left.mp4"
    right = tmp_path / "right.mp4"
    _make_color_clip(left, "0x1e293b", dur=1.2)
    _make_color_clip(right, "0xea580c", dur=1.2)

    split_out = tmp_path / "split_16_9.mp4"
    res_path = compose_split_compare(
        left_video=left,
        right_video=right,
        output_path=split_out,
        orientation="16:9",
        duration_sec=1.0,
    )
    assert Path(res_path).exists()
    assert Path(res_path).stat().st_size > 1000
    probe_split = subprocess.run(
        [resolve_ffmpeg(), "-i", str(res_path)],
        capture_output=True, text=True, encoding="utf-8", errors="replace",
    ).stderr
    assert "1280x720" in probe_split

    # 再测一段自动剪辑合并输出
    merged_out = tmp_path / "merged.mp4"
    merged_path = assemble_clips(
        clip_paths=[str(left), str(right)],
        output_path=merged_out,
        width=1280,
        height=720,
    )
    assert Path(merged_path).exists()
    assert Path(merged_path).stat().st_size > 1000
    assert list(tmp_path.glob(".tmp_asm_*")) == []
    assert list(tmp_path.glob(".tmp_split_*")) == []


def test_assemble_clips_cleans_temp_dir_on_failure(tmp_path: Path, monkeypatch):
    left = tmp_path / "left.mp4"
    right = tmp_path / "right.mp4"
    _make_color_clip(left, "0x1e293b", dur=0.8)
    _make_color_clip(right, "0xea580c", dur=0.8)

    out_target = tmp_path / "final_atomic.mp4"
    out_target.write_bytes(b"ORIGINAL_VALID_CONTENT")

    orig_run = editor_tools._run_ffmpeg
    call_counter = {"n": 0}

    def flaky_run(args: list[str]) -> None:
        call_counter["n"] += 1
        if call_counter["n"] == 2:
            raise RuntimeError("模拟第二个片段转码异常")
        orig_run(args)

    monkeypatch.setattr(editor_tools, "_run_ffmpeg", flaky_run)

    with pytest.raises(RuntimeError, match="模拟第二个片段转码异常"):
        assemble_clips([str(left), str(right)], out_target)

    # 异常中断后 .tmp_asm_* 临时目录必须被清理干净，且目标文件不被破坏
    assert list(tmp_path.glob(".tmp_asm_*")) == []
    assert out_target.read_bytes() == b"ORIGINAL_VALID_CONTENT"
