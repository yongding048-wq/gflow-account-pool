# gflow-account-pool

**面向 AI Agent 的 Google Flow（Nano Banana / Omni 1.2 Flash / Veo 3.1）多账号池调度与 FFmpeg 自动剪辑 MCP 中间件**

[English README](README_EN.md) · [Agent Skill 模板](SKILL.md)

[![License: MIT](https://img.shields.io/badge/License-MIT-orange.svg)](LICENSE)

> **让 AI Agent 用自然语言直接控制 Google Flow**：在 **Antigravity / Claude Code / Cursor / OpenClaw** 中接入本 MCP，一句话即可指挥 Agent 自动派给多账号池并发出图、局部换款做视频、单号故障自动换号接力，并内置 FFmpeg 自动分屏对比与片段合成剪辑工具，跑通全自动成片流水线。

---

## 核心特性

1. **标准 MCP 协议驱动 Google Flow**：底层复用并隔离包装开源项目 [ffroliva/gflow-cli](https://github.com/ffroliva/gflow-cli)（MIT），将 Nano Banana 2.1 生图、Omni 1.2 Flash 视频编辑与 Veo 3.1 视频生成封装成标准化 MCP 工具（`stdio` & `streamable-http`）。
2. **三链路隔离路由与 Chrome 互斥防锁**：
   - `1 账号槽位 = 1 独立 Chrome Profile = 1 独立代理` + SQLite WAL 原子领号锁，杜绝多线程抢同一浏览器锁引发的 `ProfileLockedError`。
   - **链路精准分流**：`image_direct`（轻量化生图号池）、`video_gen`（高额度订阅视频池）、`video_edit_vip`（已完成上传授权确认的 1:1 视频局部编辑专号池）。
3. **单号熔断保护 + 自动 Failover 接力**：
   - 某个 Google Flow 账号触发 `429` 限流、临时风控或需人工验证（`exit 46` / `needs_auth`）时，仅挂起该槽位进入冷却/等待确认，**当前任务自动切换池内下一健康账号接手完成**。
   - 预算超上限（`exit 45`）前置零扣费拦截，绝不烧爆积分。
4. **内置 Agent 自动剪辑 MCP 工具**：
   - `agent_compose_split_compare`：自动将原参考底片与 Google Flow 生成替换片合成左/右 1:1 同步分屏对比（支持 `9:16` 与 `16:9`）。
   - `agent_assemble_video`：自动对齐多片段分辨率/帧率、无缝合并并混入配音音轨，直接输出可发布 MP4。
5. **Bento Grid 可视化调度看板**：内置单页实时看板，直观查看各槽位积分、链路、熔断恢复操作与一键复制 Agent MCP 配置。

---

## 架构总览

```mermaid
flowchart LR
    U["用户一句话指令"] --> A["AI Agent (Antigravity / Claude Code / Cursor)"]
    A -->|Standard MCP| M["gflow-account-pool MCP Server"]
    M --> R{"PoolRouter 三链路原子选号"}
    R -->|image_direct| S1["Slot 1 · flow_img_01 (直连无头生图)"]
    R -->|video_gen| S2["Slot 2 · flow_vid_01 (Veo / Omni 池)"]
    R -->|video_edit_vip| S3["Slot 3 · flow_edit_vip (已授权局部编辑)"]
    S2 -. 限流 / 弹窗熔断 .-> R
    M -->|生成完毕自动剪辑| E["Built-in FFmpeg Tools (分屏对比 / 拼接混音)"]
    E --> OUT["成品 MP4 输出"]
```

---

## 三步快速开始

### 1. 环境准备

需预先安装并配置好 [`gflow-cli`](https://github.com/ffroliva/gflow-cli)，并在本机为你的各个 Google Flow 账号建立独立 `--profile` 登录态：

```bash
# 为不同 Google 账号分别登录隔离 Profile（示例）
gflow auth login --profile flow_img_01
gflow auth login --profile flow_vid_01
gflow auth login --profile flow_edit_vip

# 若需对本地视频做 1:1 编辑替换，请在账号主本人终端确认一次上传权声明
gflow auth accept-upload-terms --profile flow_edit_vip
```

安装本仓库并检查环境：

```bash
git clone https://github.com/yongding048-wq/gflow-account-pool.git
cd gflow-account-pool

python -m venv .venv
# Windows: .venv\Scripts\activate  |  macOS/Linux: source .venv/bin/activate
pip install -e .

# 复制模板为本地私有配置（已被 .gitignore 忽略，不会泄露凭证）
cp config/accounts.example.json config/accounts.local.json
gflow-pool doctor
```

### 2. 启动可视化调度看板（可选）

```bash
gflow-pool serve --config config/accounts.local.json --port 8780
```

浏览器打开 `http://127.0.0.1:8780`，即可查看所有账号积分、三链路状态，并可点击 **「模拟 1 号熔断并自动切换接力」** 在零扣费前提下验证故障转移流程。

### 3. 接入你的 AI Agent（Antigravity / Claude Code / Cursor）

在你的 Agent `mcp_config.json` 中加入：

```json
{
  "mcpServers": {
    "gflow-account-pool": {
      "command": "python",
      "args": [
        "-m", "gflow_pool.cli",
        "mcp",
        "--transport", "stdio",
        "--config", "/path/to/gflow-account-pool/config/accounts.local.json"
      ]
    }
  }
}
```

现在可以直接在对话里向 Agent 发出自动化指令：
> “用 Google Flow 账号池帮我先生成 4 张无 Logo 白牌板鞋参考图，确认无商标后，把 `walk.mp4` 里的鞋子 1:1 替换掉，最后自动合成左右分屏对比成片。”

---

## MCP 暴露工具一览

| 工具名 | 说明 |
| :--- | :--- |
| `pool_status` | 查看所有 Google Flow 账号槽位状态、冷却时间、剩余积分与近期调度流水 |
| `pool_generate_image` | 调度 `image_direct` 链路账号池生图或带参考图局部洗标重绘 |
| `pool_generate_video` | 调度 `video_gen` 链路生成视频，遇单号限流自动无缝换号重试 |
| `pool_edit_video` | 调度已签上传声明的 `video_edit_vip` 专号池，执行原视频 1:1 换品编辑 |
| `pool_reset_slot` | 人工在对应 Chrome profile 完成验证弹窗后，一键解除熔断恢复接单 |
| `agent_compose_split_compare` | FFmpeg 自动剪辑：合成左原视频 / 右 Google Flow 替换片的 1:1 分屏对比视频 |
| `agent_assemble_video` | FFmpeg 自动剪辑：多段视频统一尺寸拼接 + 可选配音混音封装 MP4 |

---

## 安全与合规边界说明

- **严禁提交真实账号数据**：`config/**/*.json`（白名单仅保留 `config/accounts.example.json`）、`**/accounts.json`、`*.local.json`、`*secret*.json`、`credentials*.json`、`.pool_local.key`、`*.db*`/`*.sqlite*`/`*.log*`、Chrome profile 目录及 `*storage_state*.json` / `*cookies*` 均已默认在 `.gitignore` 中严格拦截（含大小写变体）；请勿将个人 Cookie、邮箱或代理密码提交进仓库。
- **全链路凭证脱敏与数据库密封**：
  - Web 看板、HTTP API（`/api/pool/status`、`/api/slots/{slot_name}/reset`）与 MCP 工具（`pool_status`、`pool_reset_slot`）均会自动对代理账密做掩码处理（仅显示 `scheme://***:***@host:port`，含 `?`/`#` 密码与裸代理同样脱敏），并将落盘报错、`prompt`、`output_files` 与历史记录清洗掉 `Cookie`、`__Secure-1PSID`、`access_token`/`refresh_token`、`Bearer` Token、真实邮箱及本地用户名路径。
  - SQLite 中的代理字段使用同目录 `.pool_local.key` 密封加密存储（防止拷贝 `pool_state.db` 暴露明文口令），仅在拉起隔离的 `gflow-cli` 子进程环境变量时还原注入，直连槽位会显式清除残留 `GFLOW_CLI_BROWSER_PROXY`。
  - `gflow-pool doctor` 默认对本机路径脱敏展示，仅显式传 `--show-raw-paths` 才输出原始路径。
- **接口写保护与多团队局域网安全**：`POST` 管理接口与 `/mcp` 端点默认仅允许回环地址并执行同源 `Origin` / `Referer` / `Host` 防 CSRF 校验，支持通过 `GFLOW_POOL_API_TOKEN` 开启 Bearer Token 鉴权；当使用 `gflow-pool serve --host 0.0.0.0` 开放多团队局域网联机时，支持自动局域网访问并可通过 `GFLOW_POOL_ALLOWED_HOSTS` 锁定允许的域名/IP。
- **开源提交前防泄露自检（零外部依赖，支持暂存区与 UTF-16 扫描）**：
  ```bash
  # 手动扫描当前 Git 已跟踪文件与暂存区（--staged 仅检查暂存索引内容）
  python scripts/check_secrets.py --staged
  # 或通过 CLI 子命令运行
  gflow-pool check-secrets --staged

  # 仓库本地已内置 .git/hooks/pre-commit（调用 scripts/check_secrets.py --staged）；
  # 也可搭配 .pre-commit-config.yaml 启用：
  pip install pre-commit && pre-commit install
  ```
- **尊重平台人机校验**：本工具在遭遇账号失效、验证码或一次性版权声明弹窗（`exit 46`）时会**显式停止对应槽位并提示人类确认**，不绕过安全验证或人机校验。
- **消费端合理使用边界**：本项目适合个人及小团队提升多账号排队效率与容灾稳定性，请遵守 Google Flow 相关服务条款，勿用于高并发滥用。

## 开源致谢

- 底层 Google Flow 驱动能力致敬 [ffroliva/gflow-cli](https://github.com/ffroliva/gflow-cli)（MIT）。
- 多账号池熔断与额度分级设计参考了社区优秀路由实践 [caidaoli/ccLoad](https://github.com/caidaoli/ccLoad) 与 [cheaper-inference/OmniRoute](https://github.com/cheaper-inference/OmniRoute)。
