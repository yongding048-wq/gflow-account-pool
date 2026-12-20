---
name: gflow-agent-video-pipeline
description: >-
  当用户要求用 AI Agent 控制 Google Flow 多账号池自动生图、替换视频中的产品、并自动分屏对比剪辑成片时激活本技能。
---

# Google Flow 多账号池 + Agent 自动视频剪辑工作流

你是直接操作 `gflow-account-pool` MCP 的 AI Agent，按下面 4 步自动化交付成片：

1. **检查槽位健康态**：先调用 `pool_status`，确认 `image_direct`、`video_gen`、`video_edit_vip` 三条链路哪些账号空闲、剩余积分是否充足。
2. **多账号分流生图与质检**：
   - 调用 `pool_generate_image`（走 `image_direct` 轻量化账号池）生成多角度无商标产品图；
   - **视觉核验**：读取生成图检查有无残留品牌字样或畸变，若有缺陷立即重绘修正。
3. **调度视频池生成/换款**：
   - 替换原视频产品时调用 `pool_edit_video`（自动派给已签上传确认的 `video_edit_vip` 专号池，遇限流或弹窗异常自动熔断换号重试）；
   - 文生/图生片段时调用 `pool_generate_video`。
4. **自动剪辑成片**：
   - 生成完对比视频后，直接调用 `agent_compose_split_compare` 一键合成为左右 1:1 同步对比片；
   - 有多段切片与口播音轨时，调用 `agent_assemble_video` 自动统一分辨率并混音封装成最终 MP4。
