"""核心数据模型：Google Flow 账号槽位、链路类型、任务单与执行结果。"""

from __future__ import annotations

from enum import Enum
from typing import Any
from pydantic import BaseModel, Field

from .privacy import mask_proxy_url, redact_secrets, sanitize_meta


class LaneType(str, Enum):
    """三类隔离调度链路，避免普通号误抢高配任务或撞锁。"""

    IMAGE_DIRECT = "image_direct"        # Nano Banana 2.1 等无头直连生图/洗图
    VIDEO_GEN = "video_gen"              # Veo / Omni 文生视频或参考图生视频
    VIDEO_EDIT_VIP = "video_edit_vip"    # 上传本地参考视频+参考图的 1:1 局部换款编辑（需已人工确认上传条款）


class SlotStatus(str, Enum):
    """账号槽位运行态（支持单号熔断隔离）。"""

    READY = "ready"            # 健康空闲，可被 Agent 调度
    BUSY = "busy"              # 正在持有专属 Chrome profile 锁运行任务
    COOLDOWN = "cooldown"      # 触发限流/风控后自动退避冷却，暂不派单
    NEEDS_AUTH = "needs_auth"  # 登录失效或首次上传授权弹窗，需人工在对应 profile 点一次确认


class AccountConfig(BaseModel):
    """单个 Google Flow 账号槽位配置（严禁在仓库中填入真实 Cookie 或邮箱）。"""

    name: str = Field(..., min_length=2, max_length=64)
    profile: str = Field(..., min_length=1, max_length=64)
    lanes: list[LaneType] = Field(default_factory=lambda: [LaneType.IMAGE_DIRECT])
    proxy: str = ""
    max_credits_per_task: int = Field(default=120, ge=0, le=2000)
    initial_credits: int = Field(default=10000, ge=0)
    upload_consented: bool = False
    agent_centric_allowed: bool = False
    notes: str = ""


class SlotState(BaseModel):
    """持久化后的槽位运行时状态快照。"""

    name: str
    profile: str
    lanes: list[str]
    proxy: str = ""
    status: SlotStatus = SlotStatus.READY
    credits_remaining: int = 0
    max_credits_per_task: int = 120
    upload_consented: bool = False
    agent_centric_allowed: bool = False
    cooldown_until: float = 0.0
    total_succeeded: int = 0
    total_failed: int = 0
    last_error: str | None = None
    last_used_at: float = 0.0
    notes: str = ""
    owner_pid: int = 0
    locked_at: float = 0.0

    def masked(self) -> "SlotState":
        """返回对 profile、代理账密、报错与备注脱敏后的安全槽位快照，严禁对外暴露明文凭证。"""
        return self.model_copy(
            update={
                "profile": redact_secrets(self.profile),
                "proxy": mask_proxy_url(self.proxy),
                "last_error": redact_secrets(self.last_error) if self.last_error else None,
                "notes": redact_secrets(self.notes) if self.notes else "",
            }
        )

    def to_public_dict(self) -> dict[str, Any]:
        """导出供 Web UI、HTTP API 与 MCP Tool 展示的脱敏字典。"""
        return self.masked().model_dump()


class TaskRecord(BaseModel):
    """调度任务与自动化剪辑追踪记录。"""

    task_id: str
    lane: str
    action: str
    slot_name: str | None = None
    status: str  # queued | running | succeeded | failed
    prompt: str = ""
    attempts: int = 0
    output_files: list[str] = Field(default_factory=list)
    error: str | None = None
    meta: dict[str, Any] = Field(default_factory=dict)
    created_at: float
    finished_at: float | None = None

    def sanitized(self) -> "TaskRecord":
        """返回经过提示词、产物路径、异常信息与元信息（含 attempt_history）全量脱敏后的安全任务副本。"""
        return self.model_copy(
            update={
                "prompt": redact_secrets(self.prompt),
                "output_files": [redact_secrets(p) for p in self.output_files],
                "error": redact_secrets(self.error) if self.error else None,
                "meta": sanitize_meta(self.meta),
            }
        )

    def to_public_dict(self) -> dict[str, Any]:
        """导出供外部展示的脱敏任务字典。"""
        return self.sanitized().model_dump()
