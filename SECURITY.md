# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability or rule bypass in **AgentGate**, please report it privately via GitHub Security Advisories on `momo-api/agentgate` rather than opening a public issue. Include a minimal **benign** reproduction fixture (never live malware).

We aim to acknowledge reports within 48 hours and provide a fix or mitigation guidance within 7 days.

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `0.3.x` | Yes |
| `< 0.3.0` | No |

## Threat Model (4-Layer Defense)

AgentGate targets AI developer toolchain attacks mapped to **OWASP MCP Top 10** and **OWASP Top 10 for Agentic Applications (ASI, 2026)**:

| Layer | Component | Threats Mitigated |
| :--- | :--- | :--- |
| **L1: Pre-Install Gate** | `agentgate scan [--rules] [--ai]` | `MCP01`, `MCP03`, `MCP04`, `MCP05`, `ASI01`, `ASI04`, `ASI05` — 20 built-in rules (`curl \| sh`, reverse shells, known IOCs, invisible Unicode/Tag-block steganography, `.cursorrules`/`SKILL.md` concealment backdoors, OS keychain access, hardcoded secrets, persistence hooks, EICAR), hot-reloadable YAML rule packs, and optional LLM semantic audit. |
| **L2: ETDI Runtime Proxy** | `agentgate proxy` / `agentgate protect` | `MCP01`, `MCP03`, `MCP08` — first-trust tool-poisoning interception (`-32004`), SHA-256 pinning of `tools/list` schemas (blocks Rug Pull drift with `-32003`), outbound secret redaction in `client -> MCP` payloads, and complete JSONL telemetry. |
| **L3: Zero-Trust Sandbox** | `agentgate run --sandbox [--net-none]` | `ASI05` — Linux `bubblewrap` and macOS `sandbox-exec` (Seatbelt SBPL) isolation with stripped env vars, denied credential directories, scoped workspace mount, and optional network denial. |
| **L4: Host Sentinel & Daemon** | `agentgate audit [--notify]` / `daemon` / `ui` | `MCP09`, host persistence & miners — baseline SHA-256 drift detection for AI configs and autostart/LaunchAgents entries, `~/.ssh/authorized_keys` & plaintext key checks, `/etc/ld.so.preload`, `crontab`, GPU utilization anomalies, companion egress firewall status, and local-only Web Cockpit (`127.0.0.1`). |

## Testing Policy

Automated interception tests (`tests/container_e2e_test.sh`) strictly use **benign synthetic fixtures** (EICAR standard test string and non-propagating mock scripts) executed inside offline Docker containers (`--network none`). Live malware is never fetched, stored, or executed.
