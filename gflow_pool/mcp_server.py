"""标准 MCP Server：供 Antigravity / Claude Code / Cursor / OpenClaw 调用 Google Flow 多账号池与自动剪辑工具。"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from mcp.server.mcpserver import MCPServer

from .editor_tools import assemble_clips, compose_split_compare
from .gflow_runner import GflowExecutor, SubprocessGflowExecutor
from .models import AccountConfig, LaneType
from .privacy import redact_secrets
from .router import PoolRouter
from .store import PoolStore


def load_accounts_file(config_path: str | Path) -> list[AccountConfig]:
    p = Path(config_path)
    raw = json.loads(p.read_text(encoding="utf-8"))
    items = raw.get("accounts", raw) if isinstance(raw, dict) else raw
    return [AccountConfig.model_validate(item) for item in items]


def create_mcp_app(
    store: PoolStore,
    router: PoolRouter,
) -> MCPServer:
    """构建带 Google Flow 多账号路由与自动剪辑工具的标准 MCPServer 服务实例。"""
    mcp = MCPServer(
        name="gflow-account-pool",
        instructions=(
            "面向 AI Agent 的 Google Flow (Nano Banana / Omni 1.2 Flash / Veo) 多账号池调度 MCP。"
            "支持按三条隔离链路自动挑号生成图片/视频/局部换款编辑，单号故障自动熔断换号重试，"
            "并内置 FFmpeg 分屏对比与片段合成剪辑工具实现全自动出片闭环。"
        ),
    )

    @mcp.tool()
    def pool_status() -> dict[str, Any]:
        """查看所有 Google Flow 账号槽位的链路分工、在线健康态、冷却时间、剩余积分与近期任务。"""
        slots = [s.to_public_dict() for s in store.list_slots()]
        tasks = [t.to_public_dict() for t in store.list_tasks(limit=15)]
        ready_count = sum(1 for s in slots if s["status"] == "ready")
        return {
            "backend": "Google Flow (Nano Banana / Omni 1.2 Flash / Veo via gflow-cli)",
            "total_slots": len(slots),
            "ready_slots": ready_count,
            "slots": slots,
            "recent_tasks": tasks,
        }

    @mcp.tool()
    def pool_generate_image(
        prompt: str,
        model: str = "nano2",
        aspect: str = "9:16",
        count: int = 1,
        reference_images: list[str] | None = None,
        project: str | None = None,
        out_dir: str | None = None,
    ) -> dict[str, Any]:
        """通过 Google Flow image_direct 账号池自动选号生成或去标重绘产品参考图。"""
        rec = router.dispatch(
            lane=LaneType.IMAGE_DIRECT,
            action="image_generate",
            prompt=prompt,
            min_credits=0,
            require_upload_consent=False,
            fn=lambda slot: router.executor.run_image(
                slot=slot,
                prompt=prompt,
                model=model,
                aspect=aspect,
                count=count,
                reference_images=reference_images,
                project=project,
                out_dir=out_dir,
            ),
        )
        return rec.to_public_dict()

    @mcp.tool()
    def pool_generate_video(
        prompt: str,
        mode: str = "t2v",
        model: str = "omni-1.2-flash",
        aspect: str = "9:16",
        duration: int = 8,
        resolution: str = "720p",
        max_credits: int = 120,
        reference_images: list[str] | None = None,
        initial_frame: str | None = None,
        end_frame: str | None = None,
        project: str | None = None,
        out_dir: str | None = None,
    ) -> dict[str, Any]:
        """通过 Google Flow video_gen 高额度账号池生成视频（支持 t2v / i2v / r2v），单号异常自动切换健康号重试。"""
        rec = router.dispatch(
            lane=LaneType.VIDEO_GEN,
            action=f"video_{mode}",
            prompt=prompt,
            min_credits=max_credits,
            require_upload_consent=False,
            fn=lambda slot: router.executor.run_video(
                slot=slot,
                prompt=prompt,
                mode=mode,
                model=model,
                aspect=aspect,
                duration=duration,
                resolution=resolution,
                count=1,
                max_credits=max_credits,
                reference_images=reference_images,
                initial_frame=initial_frame,
                end_frame=end_frame,
                project=project,
                out_dir=out_dir,
            ),
        )
        return rec.to_public_dict()

    @mcp.tool()
    def pool_edit_video(
        source_video: str,
        prompt: str,
        reference_images: list[str] | None = None,
        model: str = "omni-1.2-flash",
        aspect: str = "9:16",
        resolution: str = "720p",
        max_credits: int = 150,
        project: str | None = None,
        out_file: str | None = None,
    ) -> dict[str, Any]:
        """调度已签上传授权的 Google Flow video_edit_vip 账号，对原参考视频做 1:1 局部换鞋/换品编辑。"""
        rec = router.dispatch(
            lane=LaneType.VIDEO_EDIT_VIP,
            action="video_edit",
            prompt=prompt,
            min_credits=max_credits,
            require_upload_consent=True,
            fn=lambda slot: router.executor.run_video_edit(
                slot=slot,
                source=source_video,
                prompt=prompt,
                reference_images=reference_images,
                model=model,
                aspect=aspect,
                resolution=resolution,
                count=1,
                max_credits=max_credits,
                project=project,
                out_file=out_file,
            ),
        )
        return rec.to_public_dict()

    @mcp.tool()
    def pool_reset_slot(
        slot_name: str,
        new_credits: int | None = None,
        upload_consented: bool | None = None,
    ) -> dict[str, Any]:
        """在账号完成一次手动登录或弹窗确认后，解除熔断隔离状态使其恢复接单。"""
        slot = store.reset_slot(slot_name, new_credits=new_credits, upload_consented=upload_consented)
        if not slot:
            return {"ok": False, "error": f"未找到账号槽位: {slot_name}"}
        return {"ok": True, "slot": slot.to_public_dict()}

    @mcp.tool()
    def agent_compose_split_compare(
        left_video: str,
        right_video: str,
        output_path: str,
        orientation: str = "9:16",
        duration_sec: float | None = None,
    ) -> dict[str, Any]:
        """供 AI Agent 在生成完毕后自动剪辑：把原视频与 Google Flow 替换视频合成左右 1:1 同步对比片。"""
        try:
            out = compose_split_compare(
                left_video=left_video,
                right_video=right_video,
                output_path=output_path,
                orientation=orientation,
                duration_sec=duration_sec,
            )
        except Exception as exc:
            raise type(exc)(redact_secrets(str(exc))) from None
        return {
            "ok": True,
            "output_path": out,
            "output_path_redacted": redact_secrets(out),
            "orientation": orientation,
        }

    @mcp.tool()
    def agent_assemble_video(
        clip_paths: list[str],
        output_path: str,
        audio_path: str | None = None,
        width: int = 1280,
        height: int = 720,
    ) -> dict[str, Any]:
        """供 AI Agent 在批生成完毕后自动剪辑：将多个片段统一规格无缝拼接，可选混入配音成片。"""
        try:
            out = assemble_clips(
                clip_paths=clip_paths,
                output_path=output_path,
                audio_path=audio_path,
                width=width,
                height=height,
            )
        except Exception as exc:
            raise type(exc)(redact_secrets(str(exc))) from None
        return {
            "ok": True,
            "output_path": out,
            "output_path_redacted": redact_secrets(out),
            "clips_merged": len(clip_paths),
        }

    return mcp


def build_default_runtime(
    config_path: str | Path,
    db_path: str | Path,
    executor: GflowExecutor | None = None,
) -> tuple[PoolStore, PoolRouter]:
    store = PoolStore(db_path=db_path)
    accounts = load_accounts_file(config_path)
    store.sync_accounts(accounts)
    router = PoolRouter(store=store, executor=executor or SubprocessGflowExecutor())
    return store, router
