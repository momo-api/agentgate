# AgentGate v1.1.0（AI 时代的 Linux / macOS 火绒）

[![CI](https://github.com/momo-api/agentgate/actions/workflows/ci.yml/badge.svg)](https://github.com/momo-api/agentgate/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/momo-api/agentgate)](https://github.com/momo-api/agentgate/releases)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

**单二进制 Rust 实现、零强制云端上传**——将 **CO-RE eBPF LSM 内核凭据保险箱**、**VirusTotal `yara-x` 二进制查杀引擎**、**实时文件守卫 + 异或中和隔离区**、**AI 进程树溯源**、**原生桌面托盘 + 实时拦截弹窗**、**ETDI MCP 代理** 与 **零信任沙箱** 融为一体。

![AgentGate Demo](assets/demo.gif)

## 五层火绒级防护架构

| 防护层 | 核心命令 | 能力说明 |
| :--- | :--- | :--- |
| **L0 · 内核主防（eBPF LSM）** | `sudo bash scripts/enable-kernel-shield.sh` / `agentgate shield` | 基于 Linux `bpf` LSM + BTF（`aya 0.16`），挂载 `lsm/file_open`、`lsm/bprm_check_security`、`lsm/socket_connect`：保护 `~/.ssh`、`*.kdbx`、浏览器凭据，并内置 **32,768 容量 `BLOCKED_IPV4`** 自动加载万级实时 C2/恶意 IP 库。 |
| **L0.5 · 实时守卫、病毒库与联网控制** | `agentgate feed update` / `agentgate net` / `agentgate guard` | 自动同步开源 **SHA-256 恶意哈希库 + 万级 C2 IP 黑名单 + 校验通过的社区 YARA 规则**；免 `sudo` 实时监控进程外连与 AI 进程树溯源，支持火绒风分级弹窗（`我知道了` / `保持隔离/恢复` / `拉黑 IP 并强杀` / `放行并记住`）。 |
| **L1 · 安装前门控** | `agentgate scan <目录> [--rules] [--yara] [--quarantine] [--clamav] [--ai]` | 20 条内置规则 + YAML 热加载规则 + **20 条内置 YARA-X 多平台二进制/脚本特征** + O(1) 哈希库 + 可选 **ClamAV**（`scripts/setup-clamav.sh`）+ 可选本地 LLM 语义深审。 |
| **L2 · ETDI 运行时代理** | `agentgate protect [--apply]` / `agentgate proxy` | 首次信任阻断工具投毒（`-32004`）、SHA-256 锁定阻断 Rug Pull（`-32003`）、出站密钥打码（`MCP01`），一键接管/备份/回滚本地 AI 客户端 MCP 配置。 |
| **L3 · 零信任沙箱** | `agentgate run --sandbox [--net-none] -- <命令>` | Linux `bubblewrap` / macOS `sandbox-exec`（Seatbelt），隔离敏感目录与环境变量，支持断网运行。 |
| **L4 · 托盘弹窗与控制台** | `agentgate daemon install` / `agentgate ui` | 一键安装后台控制台（`http://127.0.0.1:17654` 中英双语）、实时守卫、10 分钟定时巡检与 **Ubuntu 顶部状态栏盾牌托盘 + 火绒风实时拦截弹窗**（保持拦截 / 恢复文件 / 信任程序）。 |

## 快速上手

```bash
git clone https://github.com/momo-api/agentgate.git
cd agentgate
bash bpf/build_bpf.sh            # Linux 编译 CO-RE eBPF LSM 内核程序
cargo build --release
install -m 755 target/release/agentgate ~/.local/bin/agentgate
install -m 755 scripts/agentgate-tray.py ~/.local/bin/agentgate-tray

agentgate daemon install --port 17654 --interval-min 10
agentgate audit --save-baseline
agentgate shield --status        # 查看内核主防就绪状态（免 sudo）
sudo bash scripts/enable-kernel-shield.sh   # 开启内核级 eBPF LSM 同步阻断
```

## 离线容器 10 项端到端测试

全部使用 **100% 无害合成样本**（EICAR 标准测试串、模拟脚本与非可执行 ELF 字节），绝不接触真实木马：

```bash
bash tests/container_e2e_test.sh
```

## 开源协议
核心代码采用 **Apache-2.0**；`bpf/agentgate_lsm.bpf.c` 因 Linux 内核 BPF 校验器要求采用 `Dual BSD/GPL`。商业规划见 [docs/COMMERCIAL.md](docs/COMMERCIAL.md)。
