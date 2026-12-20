"""实测 Agent 内置 FFmpeg 自动剪辑工具（生成真实测试视频，跑通分屏对比与片段合成）。"""

from __future__ import annotations

import subprocess
from pathlib import Path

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
