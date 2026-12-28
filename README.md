# AgentGate

[![CI](https://github.com/momo-api/agentgate/actions/workflows/ci.yml/badge.svg)](https://github.com/momo-api/agentgate/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/momo-api/agentgate)](https://github.com/momo-api/agentgate/releases)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-1.98%2B-orange.svg)](https://www.rust-lang.org/)

**AI-Era Huorong-Style Local Security Gatekeeper (`v1.0.0`)** — Single Rust binary for **Linux & macOS**. Zero mandatory cloud uploads. Combines **CO-RE eBPF LSM Kernel Credential Vault**, **VirusTotal `yara-x` Real-Time Guard + XOR Quarantine Vault**, **ETDI MCP Rug-Pull Proxy**, **Cross-Platform Zero-Trust Sandboxing**, **AI Process-Tree Lineage**, and a **Native Top-Bar Tray + Interactive Threat Popup**.

![AgentGate Demo](assets/demo.gif)

> **Why AgentGate v1.0?**
> Traditional antivirus misses AI supply-chain attacks (poisoned `SKILL.md` / `.cursorrules`, invisible Unicode Tag blocks, MCP *Rug Pulls*, secret exfiltration). On the flip side, lightweight prompt scanners miss **OS-level kernel protection, binary ELF/Mach-O malware, real-time quarantine, and interactive popups**.
> AgentGate v1.0 closes the full gap with a **5-layer local-first defense** designed for developers running **Claude Code, Claude Desktop, Cursor, Antigravity, Codex**, and local MCP servers.

## Five-Layer Architecture

```mermaid
flowchart TB
    K["L0 · CO-RE eBPF LSM Kernel Shield (aya)<br/>lsm/file_open · lsm/bprm_check_security · lsm/socket_connect"] --> R["L0.5 · Real-Time Guard (inotify / fanotify)<br/>YARA-X · Auto-Quarantine · AI Process Tree"]
    R --> T["Native GTK3 Tray & Interactive Popup<br/>Keep Blocked / Restore / Trust Binary"]
    U["AI Client<br/>(Claude / Cursor / Antigravity / Codex)"] --> L1["L1 · Pre-Install Gate<br/>scan --rules --yara --quarantine --ai"]
    U --> L2["L2 · ETDI Runtime Proxy<br/>protect / proxy (-32004 / -32003 / MCP01)"]
    L2 --> L3["L3 · Zero-Trust Sandbox<br/>bubblewrap (Linux) / Seatbelt (macOS)"]
    K -. RingBuf events .-> L4["L4 · Host Sentinel & Cockpit v1.0<br/>audit --notify / daemon / ui :17654"]
    R -. Alerts / Quarantine .-> L4
    L2 -. JSONL telemetry .-> L4
```

| Layer | Command | What It Stops |
| :--- | :--- | :--- |
| **L0 · Kernel Shield** | `sudo bash scripts/enable-kernel-shield.sh` / `agentgate shield` | **In-kernel credential vault & egress shield** (Linux 5.7+ with `bpf` LSM + BTF): blocks unauthorized reads of `~/.ssh`, `*.kdbx`, browser stores, and AI configs via `lsm/file_open`, blocks flagged inodes via `lsm/bprm_check_security`, and enforces `BLOCKED_IPV4` via `lsm/socket_connect` with RingBuf AI process-tree telemetry. |
| **L0.5 · Real-Time Guard & Vault** | `agentgate guard [--mode user\|fanotify]` / `agentgate quarantine` | **Drop-zone auto-quarantine & pre-exec guard**: watches `~/Downloads`, AI config dirs, and `/tmp/agentgate-drop` via `inotify` (unprivileged) or optional root `fanotify` (`FAN_OPEN_EXEC_PERM`). Threat hits are XOR-neutralized (`0xA5`, mode `0400`) in `~/.local/share/agentgate/quarantine/` with reversible restore and native desktop popup. |
| **L1 · Pre-Install Gate** | `agentgate scan <path> [--rules] [--yara] [--quarantine] [--ai]` | 20 built-in rules + hot-reloadable YAML packs + **VirusTotal `yara-x`** binary/ELF/Mach-O/script signature engine + optional OpenAI-compatible local LLM semantic audit for stealth prompt injection. |
| **L2 · ETDI Runtime Proxy** | `agentgate protect [--apply]` / `agentgate proxy` | First-trust tool-poisoning block (`-32004`), SHA-256 `tools/list` pinning (`-32003` Rug Pull block), outbound secret redaction (`MCP01`), and one-click MCP config wrap/revert with backups. |
| **L3 · Zero-Trust Sandbox** | `agentgate run --sandbox [--net-none] -- <cmd>` | Linux `bubblewrap` and macOS `sandbox-exec` (Seatbelt SBPL) isolation with stripped env vars, denied credential dirs, scoped workspace mount, and optional network denial. |
| **L4 · Sentinel, Tray & Cockpit** | `agentgate daemon install` / `agentgate ui` | Installs `systemd --user` / `launchd` units for the local EN/中文 **Web Cockpit (`127.0.0.1:17654`)**, live file guard, periodic `audit --notify` (10m), and native Ubuntu top-bar tray icon + Huorong-style popup (`scripts/agentgate-tray.py`). |

## Comparison

| Capability | AgentGate v1.0 | Traditional AV | Lightweight MCP Scanners |
| :--- | :---: | :---: | :---: |
| Single Rust binary, local-first | **Yes** | Heavy daemon | Python/SaaS |
| CO-RE eBPF LSM credential vault | **Yes (`aya`)** | Kernel driver | — |
| YARA-X binary/ELF/Mach-O engine | **Yes** | Proprietary | — |
| Real-time guard + XOR quarantine vault | **Yes** | Yes | — |
| Native tray + interactive threat popup | **Yes (GTK3)** | Yes | — |
| Invisible Unicode / `.cursorrules` stego | **Yes (`AG-014`)** | — | Partial |
| MCP Rug-Pull pin + secret redaction | **Yes (`-32003`/`-32004`)** | — | Partial |
| Optional local LLM semantic audit (`--ai`) | **Yes** | — | Cloud API |

## Quick Start

### Build from Source

```bash
git clone https://github.com/momo-api/agentgate.git
cd agentgate
bash bpf/build_bpf.sh            # Optional on Linux: compiles CO-RE eBPF LSM object
cargo build --release
install -m 755 target/release/agentgate ~/.local/bin/agentgate
install -m 755 scripts/agentgate-tray.py ~/.local/bin/agentgate-tray
```

### Everyday Commands

```bash
# 1. Start Cockpit UI, live file guard, desktop tray popup & 10m sentinel
agentgate daemon install --port 17654 --interval-min 10
agentgate audit --save-baseline

# 2. Check CO-RE eBPF LSM kernel shield readiness (unprivileged)
agentgate shield --status

# 3. Optional (Linux root): activate in-kernel eBPF LSM enforcement
sudo bash scripts/enable-kernel-shield.sh

# 4. Scan untrusted Skill / MCP / binary (static + YAML + YARA-X + optional AI)
agentgate scan ./untrusted-skill
agentgate scan --quarantine ./suspicious-drop
agentgate quarantine list
agentgate yara list

# 5. Manage Huorong-style HIPS policy (vault paths, trusted binaries, IP denylist)
agentgate policy show
agentgate policy trust-bin my-cli
agentgate policy block-ip 198.51.100.42
agentgate policy mode enforce

# 6. Protect local AI client MCP configs (with timestamped backups + revert)
agentgate protect --status
agentgate protect --apply --client claude-desktop
```

## Offline Container E2E Threat-Simulation Suite (10/10)

Runs **10 controlled, 100% benign** attack simulations (EICAR, mock *LeaderboardCoup*, *Operation MIOU*, npm `postinstall`, stealth prompt injection, ETDI Rug Pull + secret redaction, `bwrap` containment, Host Sentinel tamper, Web Cockpit v1.0 10-endpoint check, invisible Unicode + first-trust `-32004` + YAML rules, `protect` round-trip, YARA-X ELF IOC + quarantine/restore, and CO-RE eBPF LSM ELF section verification):

```bash
bash tests/container_e2e_test.sh
```

No live malware is ever fetched, stored, or executed.

## Open-Source Core vs Pro / Team

See [docs/COMMERCIAL.md](docs/COMMERCIAL.md). Core binary is **Apache-2.0**; optional companion egress firewall (`evilsocket/opensnitch`, GPL-3.0) runs independently via `bash scripts/setup-opensnitch.sh`.

## License

Licensed under the [Apache License, Version 2.0](LICENSE). The CO-RE eBPF LSM kernel program (`bpf/agentgate_lsm.bpf.c`) is dual-licensed `Dual BSD/GPL` as required by the Linux kernel BPF verifier.
