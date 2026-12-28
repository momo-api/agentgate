# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability or rule bypass in **AgentGate**, please report it privately via GitHub Security Advisories on `momo-api/agentgate` rather than opening a public issue. Include a minimal **benign** reproduction fixture (never live malware).

We aim to acknowledge reports within 48 hours and provide a fix or mitigation guidance within 7 days.

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `1.1.x` | Yes |
| `1.0.x` | Security fixes only |
| `< 1.0.0` | No |

## Threat Model (5-Layer Defense — "AI-Era Huorong")

AgentGate targets both traditional developer malware and AI supply-chain attacks mapped to **OWASP MCP Top 10** and **OWASP Top 10 for Agentic Applications (ASI, 2026)**:

| Layer | Component | Threats Mitigated |
| :--- | :--- | :--- |
| **L0 · Kernel Shield** | `agentgate shield` (CO-RE eBPF LSM via `aya`) | In-kernel `lsm/file_open` credential vault protection (`~/.ssh`, `*.kdbx`, browser stores, AI configs), `lsm/bprm_check_security` inode execution block, and `lsm/socket_connect` IPv4 denylist with RingBuf AI process-tree telemetry. |
| **L0.5 · Real-Time Guard** | `agentgate guard [--mode user\|fanotify]` | Always-on `inotify` drop-zone watcher (unprivileged) + optional root `fanotify` `FAN_OPEN_EXEC_PERM` synchronous pre-exec blocker, paired with XOR-neutralized Quarantine Vault (`0400`, reversible restore) and interactive GTK3 tray popups. |
| **L1 · Pre-Install Gate** | `agentgate scan [--rules] [--yara] [--quarantine] [--ai]` | 20 built-in rules + hot-reloadable YAML packs + **VirusTotal `yara-x`** binary/ELF/Mach-O/script signature engine + optional local LLM semantic audit for stealth prompt injection. |
| **L2 · ETDI Runtime Proxy** | `agentgate proxy` / `agentgate protect` | First-trust tool-poisoning interception (`-32004`), SHA-256 pinning of `tools/list` schemas (`-32003` Rug-Pull block), outbound secret redaction (`MCP01`), and complete JSONL telemetry. |
| **L3 · Zero-Trust Sandbox** | `agentgate run --sandbox [--net-none]` | Linux `bubblewrap` and macOS `sandbox-exec` (Seatbelt SBPL) isolation with stripped env vars, denied credential directories, scoped workspace mount, and optional network denial. |
| **L4 · Host Sentinel & UI** | `agentgate daemon install` / `agentgate ui` | Periodic `audit --notify`, SHA-256 baselines, SSH/crontab/`ld.so.preload`/GPU miner checks, native top-bar tray icon, and local-only EN/中文 Web Cockpit (`127.0.0.1:17654`). |

## Testing Policy

Automated interception tests (`tests/container_e2e_test.sh`) strictly use **benign synthetic fixtures** (EICAR standard test string, non-propagating mock scripts, and non-executable ELF byte buffers) executed inside offline Docker containers (`--network none`). Live malware is never fetched, stored, or executed.
