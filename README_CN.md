# AgentGate（AI 开发环境本地安全门控 v0.3.0）

[![CI](https://github.com/momo-api/agentgate/actions/workflows/ci.yml/badge.svg)](https://github.com/momo-api/agentgate/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/momo-api/agentgate)](https://github.com/momo-api/agentgate/releases)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

**单二进制 Rust 实现、零强制云端上传、支持 Linux 与 macOS**——专为使用 Antigravity、Claude Code、Claude Desktop、Cursor、Codex 与本地 MCP 的开发者打造，补齐传统杀软对 AI 供应链木马（恶意 MCP、投毒 Skill、`.cursorrules` 隐形 Unicode 注入、生命周期窃密、运行时 Rug Pull）的防护盲区。

![AgentGate Demo](assets/demo.gif)

## 四层门控能力

| 防护层 | 核心命令 | 拦截目标 |
| :--- | :--- | :--- |
| **L1 安装前门控** | `agentgate scan <目录> [--rules <目录>] [--ai]` | 20 条内置规则（`AG-001`–`AG-020`）+ 热加载 YAML 规则库：EICAR、`curl \| sh`、反弹 Shell、隐形 Unicode/Tag 块隐写（`AG-014`）、`.cursorrules`/`SKILL.md` 隐蔽外传（`AG-015`）、MCP 工具投毒（`AG-016`）、系统钥匙串与云凭据（`AG-017`）、`postinstall`/`setup.py` 钩子、硬编码密钥；可选 `--ai` 接入本地或兼容 OpenAI 接口的 LLM 做语义深审。 |
| **L2 运行时 ETDI 代理** | `agentgate protect [--apply]` / `agentgate proxy` | 首次信任阶段即拦截工具投毒（`-32004`）；锁定 `tools/list` Schema 的 SHA-256 哈希，发现 Rug Pull 暗改立刻熔断（`-32003`）；对出站 `client -> MCP` 载荷做密钥脱敏（`MCP01`），并写入完整 JSONL 遥测日志；支持一键接管并自动备份/回滚本地 AI 客户端 MCP 配置。 |
| **L3 零信任沙箱** | `agentgate run --sandbox [--net-none] -- <命令>` | Linux 使用 `bubblewrap`，macOS 使用 `sandbox-exec`（Seatbelt SBPL），物理隔离 `~/.ssh`/钥匙串/敏感环境变量，按需彻底断网。 |
| **L4 宿主机哨兵与控制台** | `agentgate daemon install` / `agentgate ui` | 通过 `systemd --user` / `launchd` 每 10 分钟自动巡检并弹出桌面警报（`--notify`），验证 AI 配置与自启动项 SHA-256 基线、SSH 后门/明文私钥、`crontab`、`/etc/ld.so.preload`、GPU 异常挖矿与出网防火墙伴生状态，提供仅监听 `127.0.0.1:17654` 的中英双语深色 Web 安全控制台。 |

## 快速上手

```bash
# 1. 从源码构建安装
git clone https://github.com/momo-api/agentgate.git
cd agentgate
cargo build --release
install -m 755 target/release/agentgate ~/.local/bin/agentgate

# 2. 查看本机 AI 客户端 MCP 防护矩阵，并一键接管/回滚
agentgate protect --status
agentgate protect --apply --client claude-desktop
agentgate protect --revert --client claude-desktop

# 3. 初始化并校验热加载 YAML 规则库
agentgate rules init
agentgate rules validate ./rules
agentgate rules list

# 4. 扫描陌生 Skill / MCP（支持 --rules 与 --ai）
agentgate scan /path/to/skill-or-repo
agentgate scan --rules ./rules /path/to/skill-or-repo

# 5. 安装后台守护服务 + 保存宿主机基线
agentgate daemon install --port 17654 --interval-min 10
agentgate audit --save-baseline
```

## 离线容器 8 项端到端拦截测试

使用 **100% 无害合成样本**（EICAR 标准测试串 + 模拟攻击夹具，绝不接触真实木马）在断网 Docker 容器（`--network none`）中验证全部 4 层能力：

```bash
bash tests/container_e2e_test.sh
```

## 开源与商业路线

核心功能永久 **Apache-2.0 开源免费**；Pro/Team 规划见 [docs/COMMERCIAL.md](docs/COMMERCIAL.md)。
可选独立伴生出网防火墙：Ubuntu/Debian 可运行 `bash scripts/setup-opensnitch.sh` 安装 OpenSnitch（GPL-3.0）。
