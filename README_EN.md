# gflow-account-pool

**A Multi-Account Google Flow MCP Router & Automated Video Editing Toolkit for AI Agents**

[中文文档](README.md) · [Agent Skill](SKILL.md)

`gflow-account-pool` wraps [`ffroliva/gflow-cli`](https://github.com/ffroliva/gflow-cli) (MIT) as a **lane-isolated multi-account MCP server** for **Antigravity, Claude Code, Cursor, and OpenClaw**, enabling AI Agents to generate images, swap products in videos via Google Flow (`Nano Banana`, `Omni 1.2 Flash`, `Veo`), automatically fail over when one account hits a rate limit or consent prompt, and invoke built-in FFmpeg composition tools to produce final split-compare or assembled MP4 videos.

## Key Capabilities

- **One Slot = One Chrome Profile = One Lock + Optional Proxy**: SQLite WAL atomic slot leases prevent `ProfileLockedError` across concurrent Agent dispatches.
- **3-Lane Routing**: `image_direct` (headless direct image edits), `video_gen` (`t2v`/`i2v`/`r2v` high-credit pool), and `video_edit_vip` (upload-consented accounts dedicated to local video product swaps).
- **Single-Slot Circuit Breaker**: Rate limits (`429`) put only the failing slot into cooldown and automatically retry the task on the next healthy slot; upload consent or login prompts (`exit 46` / `38`) quarantine only that slot as `needs_auth` without stalling the pipeline.
- **Built-in Agent Video Editing**: Exposes `agent_compose_split_compare` and `agent_assemble_video` over MCP so Agents can complete both generation and post-production assembly in one automated loop.

## Quick Start

```bash
git clone https://github.com/yongding048-wq/gflow-account-pool.git
cd gflow-account-pool
python -m venv .venv
pip install -e .
cp config/accounts.example.json config/accounts.local.json
gflow-pool doctor
gflow-pool serve --config config/accounts.local.json --port 8780
```

## Privacy & Secret Leak Protection

- **Strict `.gitignore` Guardrails**: `config/*.json` (except `config/accounts.example.json`), `*.local.json`, `*.db*`, `*.sqlite*`, `*.log*`, Chrome profile directories (`chrome_profile*/`, `user_data/`), `*storage_state*.json`, `*cookies*`, and local media captures are excluded from version control.
- **Full-Chain Redaction**: Proxy credentials are automatically masked (`scheme://***:***@host:port`) across `SlotState.to_public_dict()`, Web UI, HTTP APIs, and MCP tools (`pool_status`, `pool_reset_slot`), and only passed to the isolated `gflow-cli` subprocess environment. Error messages, SQLite task logs, and `attempt_history` automatically strip `Bearer` tokens, `Cookie`/`Authorization` headers, real emails, and local user home paths.
- **Pre-Commit & Zero-Dependency Secret Scan**:
  ```bash
  python scripts/check_secrets.py
  # or via CLI:
  gflow-pool check-secrets
  # optional pre-commit hook (.pre-commit-config.yaml):
  pip install pre-commit && pre-commit install
  ```

See [README.md](README.md) for MCP `stdio` configuration JSON and safety disclaimers.
