# AgentGate v1.0.0（AI 时代的 Linux / macOS 火绒）

[![CI](https://github.com/momo-api/agentgate/actions/workflows/ci.yml/badge.svg)](https://github.com/momo-api/agentgate/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/momo-api/agentgate)](https://github.com/momo-api/agentgate/releases)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

**单二进制 Rust 实现、零强制云端上传**——将 **CO-RE eBPF LSM 内核凭据保险箱**、**VirusTotal `yara-x` 二进制查杀引擎**、**实时文件守卫 + 异或中和隔离区**、**AI 进程树溯源**、**原生桌面托盘 + 实时拦截弹窗**、**ETDI MCP 代理** 与 **零信任沙箱** 融为一体。

![AgentGate Demo](assets/demo.gif)

## 五层火绒级防护架构

| 防护层 | 核心命令 | 能力说明 |
| :--- | :--- | :--- |
| **L0 · 内核主防（eBPF LSM）** | `sudo bash scripts/enable-kernel-shield.sh` / `agentgate shield` | 基于 Linux `bpf` LSM + BTF（`aya 0.16`），挂载 `lsm/file_open`、`lsm/bprm_check_security`、`lsm/socket_connect`：内核当场拒绝非白名单进程读取 `~/.ssh`、`*.kdbx`、浏览器凭据与 AI 配置，拦截黑名单 inode 执行与黑名单 IP 外连，并通过 `RingBuf` 上报完整 AI 进程树。 |
| **L0.5 · 实时守卫与隔离区** | `agentgate guard [--mode user\|fanotify]` / `agentgate quarantine` | 无特权 `inotify` 实时监控 `~/下载`、`~/Downloads` 与 AI 配置目录（root 可选 `fanotify` 同步拦截执行）；命中高危自动异或中和（`0xA5`、权限 `0400`）隔离至 `~/.local/share/agentgate/quarantine/`，支持无损恢复与彻底删除。 |
| **L1 · 安装前门控** | `agentgate scan <目录> [--rules] [--yara] [--quarantine] [--ai]` | 20 条内置规则 + YAML 热加载规则 + **VirusTotal `yara-x`** 二进制/ELF/Mach-O/脚本特征库 + 可选本地 LLM 语义深审（揪出绕过正则的隐蔽社工外传）。 |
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
