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

- **Strict `.gitignore` Guardrails**: `config/**/*.json` (except `config/accounts.example.json`), `**/accounts.json`, `*.local.json`, `*secret*.json`, `credentials*.json`, `.pool_local.key`, `*.db*`, `*.sqlite*`, `*.log*`, Chrome profile directories (`chrome_profile*/`, `user_data/`), `*storage_state*.json`, `cookies*.json`, and local media captures are excluded from version control (with common case variants).
- **Full-Chain Redaction & Sealed DB Storage**: Proxy credentials (including bare `user:pass@host:port` and passwords containing `?` or `#`) are masked (`scheme://***:***@host:port`) across `SlotState.to_public_dict()`, Web UI, HTTP APIs, and MCP tools (`pool_status`, `pool_reset_slot`), sealed at rest in SQLite via `.pool_local.key`, and only passed to the isolated `gflow-cli` subprocess environment (with `GFLOW_CLI_BROWSER_PROXY` explicitly cleared for direct slots). Error messages, `prompt`, `output_files`, SQLite task logs, and `attempt_history` strip Google cookies (`__Secure-1PSID`, etc.), JSON tokens (`access_token`, `refresh_token`, etc.), `Bearer` tokens, real emails, and local user home paths. `gflow-pool doctor` redacts paths unless `--show-raw-paths` is explicitly provided.
- **API Write Protection, LAN Support & Live `/mcp` Endpoint**: State-mutating `POST` endpoints and `/mcp` enforce same-origin `Origin`/`Referer`/`Host` checks against CSRF and support optional `GFLOW_POOL_API_TOKEN` Bearer authentication; binding with `--host 0.0.0.0` allows team LAN access without `403`/`421` errors, with optional `GFLOW_POOL_ALLOWED_HOSTS` host allowlisting.
- **Pre-Commit & Zero-Dependency Secret Scan (with UTF-16 & Staged Index Support)**:
  ```bash
  python scripts/check_secrets.py --staged
  # or via CLI:
  gflow-pool check-secrets --staged
  # local .git/hooks/pre-commit is configured; optional framework hook (.pre-commit-config.yaml):
  pip install pre-commit && pre-commit install
  ```

See [README.md](README.md) for MCP `stdio` configuration JSON and safety disclaimers.
