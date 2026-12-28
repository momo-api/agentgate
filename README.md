# AgentGate

[![CI](https://github.com/momo-api/agentgate/actions/workflows/ci.yml/badge.svg)](https://github.com/momo-api/agentgate/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/momo-api/agentgate)](https://github.com/momo-api/agentgate/releases)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-1.85%2B-orange.svg)](https://www.rust-lang.org/)

**Local-first AI Developer Security Gatekeeper (`v0.3.0`)** — Single Rust binary for **Linux & macOS**. Zero mandatory cloud uploads. Built for developers running **Claude Code, Claude Desktop, Cursor, Antigravity, Codex**, and local MCP servers.

![AgentGate Demo](assets/demo.gif)

> **Why AgentGate?**
> Traditional antivirus misses AI supply-chain attacks: trojanized MCP servers (*Operation MIOU*), poisoned `skills.sh` packages (*LeaderboardCoup*), invisible Unicode instructions in `.cursorrules`, npm/PyPI lifecycle stealers, stealth prompt injection, and runtime MCP *Rug Pull* / *Tool Poisoning* (`OWASP MCP01–MCP10` & `OWASP ASI01–ASI10`).
> AgentGate unifies **Pre-Install Static + YAML + AI Semantic Scanning**, **One-Click MCP ETDI Proxy Protection**, **Cross-Platform Zero-Trust Sandboxing**, **Periodic Host Baseline Auditing**, and a **Local EN/中文 Web Security Cockpit** in one fast Rust CLI.

## Four-Layer Architecture

```mermaid
flowchart LR
    U["AI Client<br/>(Claude / Cursor / Antigravity / Codex)"] --> L1["L1: Pre-Install Gate<br/>scan --rules --ai"]
    U --> L2["L2: ETDI Runtime Proxy<br/>protect / proxy --pin"]
    L2 --> L3["L3: Zero-Trust Sandbox<br/>bwrap (Linux) / Seatbelt (macOS)"]
    L3 --> M["Untrusted MCP / Skill"]
    L4["L4: Host Sentinel & Cockpit<br/>audit --notify / daemon / ui :17654"] -. monitors .-> U
    L2 -. JSONL telemetry .-> L4
```

| Layer | Command | What It Stops |
| :--- | :--- | :--- |
| **L1 · Pre-Install Gate** | `agentgate scan <path> [--rules <dir>] [--ai]` | 20 built-in rules (`AG-001`–`AG-020`) + hot-reloadable YAML rule packs: EICAR, `curl \| sh`, reverse shells, invisible Unicode/Tag-block steganography (`AG-014`), `.cursorrules`/`SKILL.md` concealment backdoors (`AG-015`), MCP tool poisoning (`AG-016`), OS keychain & cloud creds (`AG-017`), `postinstall` / `setup.py` hooks, hardcoded secrets, plus optional OpenAI-compatible LLM semantic audit. |
| **L2 · ETDI Runtime Proxy** | `agentgate protect [--apply]` / `agentgate proxy` | **First-Trust Tool Poisoning (`-32004`), Rug Pulls (`-32003`) & Secret Leakage (`MCP01`)** — inspects & pins SHA-256 hashes of every `tools/list` schema, redacts API keys/private key headers outbound, logs complete JSONL telemetry, and wraps local client configs with automatic backups. |
| **L3 · Zero-Trust Sandbox** | `agentgate run --sandbox [--net-none] -- <cmd>` | **Startup execution before approval prompts (`ASI05`)** — runs untrusted MCP servers or scripts inside Linux `bubblewrap` or macOS `sandbox-exec` (Seatbelt SBPL) with stripped env vars, blocked `~/.ssh`/keychains, scoped workspace mount, and optional network denial. |
| **L4 · Host Sentinel & UI** | `agentgate daemon install` / `agentgate ui` | **Persistence & Crypto-Miners** — runs periodic `audit --notify` checks (`systemd --user` / `launchd`), verifies SHA-256 baselines across AI configs & autostart entries, checks `authorized_keys`, plaintext private keys, `crontab`, `/etc/ld.so.preload`, GPU anomalies, and exposes a local-only EN/中文 Web Cockpit on `127.0.0.1:17654`. |

## Comparison

| Feature | AgentGate | Cisco MCP Scanner | Invariant Labs | Trail of Bits | Traditional AV |
| :--- | :---: | :---: | :---: | :---: | :---: |
| Single Rust binary, local-first | **Yes** | Python | SaaS/Python | Python/Docs | Native agent |
| Pre-install static + custom YAML rules | **Yes** | Partial | Partial | Manual | Signatures only |
| Invisible Unicode / `.cursorrules` stego | **Yes (`AG-014`)** | — | — | — | — |
| Optional local LLM semantic scan (`--ai`) | **Yes** | Cloud API | Cloud | — | — |
| First-trust tool-poisoning block (`-32004`) | **Yes** | Scan only | Yes | — | — |
| ETDI Rug-Pull SHA-256 pinning (`-32003`) | **Yes** | — | Partial | — | — |
| Outbound secret redaction (`MCP01`) | **Yes** | — | Partial | — | — |
| OS sandbox (`bwrap` / `sandbox-exec`) | **Yes** | — | — | — | — |
| One-click MCP config wrap + revert | **Yes (`protect`)** | — | — | — | — |
| Local Host Sentinel + Web Cockpit | **Yes** | — | — | — | Yes |

## Quick Start

### Install from Release (Linux x86_64 / macOS arm64 & x86_64)

Download the archive for your platform from [GitHub Releases](https://github.com/momo-api/agentgate/releases), verify `SHA256SUMS.txt`, and place `agentgate` in your `PATH`.

### Build from Source

```bash
git clone https://github.com/momo-api/agentgate.git
cd agentgate
cargo build --release
install -m 755 target/release/agentgate ~/.local/bin/agentgate
```

### Everyday Commands

```bash
# 1. Inspect discovered AI clients (Antigravity, Claude Code, Claude Desktop, Cursor, Codex)
agentgate protect --status

# 2. Wrap a client's stdio MCP servers behind AgentGate ETDI proxy (creates timestamped backup)
agentgate protect --apply --client claude-desktop
# Revert anytime:
agentgate protect --revert --client claude-desktop

# 3. Manage hot-reloadable YAML rule packs
agentgate rules init
agentgate rules validate ./rules
agentgate rules list

# 4. Scan an untrusted Skill / MCP repo before installing (static + optional local LLM)
agentgate scan ./untrusted-skill
agentgate scan --rules ./rules ./untrusted-skill
agentgate scan --ai --ai-url http://127.0.0.1:11434/v1/chat/completions --ai-model llama3.2 ./untrusted-skill

# 5. Run untrusted code inside a zero-trust sandbox (Linux bwrap / macOS sandbox-exec)
agentgate run --sandbox --net-none -- python3 untrusted_tool.py

# 6. Install background Host Sentinel daemon (systemd --user on Linux, launchd on macOS)
agentgate daemon install --port 17654 --interval-min 10
agentgate audit --save-baseline
```

### Optional Local Config (`~/.config/agentgate/config.json`)

```json
{
  "ai_url": "http://127.0.0.1:11434/v1/chat/completions",
  "ai_model": "llama3.2",
  "ai_key": "ollama"
}
```

Priority order for `--ai`: CLI flags > environment variables (`AGENTGATE_AI_URL`, `AGENTGATE_AI_MODEL`, `AGENTGATE_AI_KEY` / `OPENAI_API_KEY`) > `~/.config/agentgate/config.json` > neutral Ollama defaults.

### Optional Companion Egress Firewall

- **Linux (Ubuntu/Debian)**: `bash scripts/setup-opensnitch.sh` (installs `evilsocket/opensnitch`, GPL-3.0, running independently).
- **macOS**: [LuLu](https://objective-see.org/products/lulu.html) or Little Snitch.

## Offline Container E2E Threat-Simulation Suite

Runs **8 controlled, 100% benign** attack simulations (EICAR, mock *LeaderboardCoup*, *Operation MIOU*, npm `postinstall`, stealth prompt injection, ETDI Rug Pull + redaction, `bwrap` containment, Host Sentinel tamper, Web Cockpit v0.3 APIs, invisible Unicode Tag-block steganography, first-trust `-32004` tool poisoning, YAML rule loading, and `protect` round-trip) inside an offline Docker container (`--network none`):

```bash
bash tests/container_e2e_test.sh
```

No live malware is ever fetched, stored, or executed.

## Open-Source Core vs Pro / Team

See [docs/COMMERCIAL.md](docs/COMMERCIAL.md) for the Apache-2.0 free core vs planned Pro/Team features (real-time signed AI malware IOC feed, cross-machine encrypted sync, org policy management, SOC 2 / OWASP compliance exports).

## Academic & Standards Alignment

- **OWASP Top 10 for Agentic Applications (2026)** (`ASI01`, `ASI02`, `ASI04`, `ASI05`, `ASI09`)
- **OWASP MCP Top 10** (`MCP01`, `MCP03`, `MCP04`, `MCP05`, `MCP08`, `MCP09`)
- **ETDI** (*Mitigating Tool Squatting and Rug Pull Attacks in MCP*, Bhatt et al., arXiv 2025)
- **MCPTox & SoK: MCP Security** (arXiv 2025–2026; DSN 2026)

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
