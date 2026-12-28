# AgentGate — Open-Source Core vs Pro / Team Roadmap

AgentGate follows an **open-core** model: everything an individual developer needs to run a local-first AI security gatekeeper is **free forever under Apache-2.0**.

| Capability | Community (Free · Apache-2.0) | Pro (\$9/mo) | Team (\$29/seat/mo) |
| :--- | :---: | :---: | :---: |
| Pre-install static scanner (`AG-001`–`AG-020`) | Yes | Yes | Yes |
| Local/BYO OpenAI-compatible AI semantic audit (`--ai`) | Yes | Yes | Yes |
| Custom YAML rules hot-reload (`~/.config/agentgate/rules/`) | Yes | Yes | Yes |
| ETDI `stdio` MCP proxy (pinning + poisoning guard + secret redaction) | Yes | Yes | Yes |
| Zero-trust sandbox (`bubblewrap` / macOS `sandbox-exec`) | Yes | Yes | Yes |
| One-click `agentgate protect` & background daemon | Yes | Yes | Yes |
| Host Sentinel + local-only Web Cockpit (`127.0.0.1`) | Yes | Yes | Yes |
| **Signed real-time AI malware / malicious MCP IOC feed** | — | Planned | Planned |
| **Encrypted cross-machine baseline & alert webhooks (Slack/TG/Email)** | — | Planned | Planned |
| **Centralized org MCP allowlists & policy sync** | — | — | Planned |
| **SOC 2 / ISO 27001 / OWASP MCP audit export (PDF/CSV)** | — | — | Planned |
| **SSO / SAML & priority vulnerability advisories** | — | — | Planned |

> **Why Apache-2.0?** Enterprises and security teams can adopt, audit, embed, and extend the core binary without viral licensing friction. Optional OS-level egress firewalls (e.g., `evilsocket/opensnitch`, GPL-3.0 on Linux; LuLu on macOS) run strictly as separate external companion processes.
