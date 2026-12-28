#!/usr/bin/env bash
set -euo pipefail

# One-command root installer for AgentGate CO-RE eBPF LSM Kernel Shield (Linux 5.7+ with bpf LSM).
# Protects ~/.ssh, password vaults, browser Cookie/Login Data, and AI configs in-kernel.

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TARGET_USER="${SUDO_USER:-$USER}"
TARGET_HOME="$(getent passwd "$TARGET_USER" | cut -d: -f6)"

if [[ "$(id -u)" -ne 0 ]]; then
  echo "Run with sudo: sudo bash $0"
  exit 1
fi

if ! grep -qw bpf /sys/kernel/security/lsm; then
  echo "ERROR: Kernel BPF LSM is not enabled (/sys/kernel/security/lsm)."
  exit 2
fi

if [[ ! -f /sys/kernel/btf/vmlinux ]]; then
  echo "ERROR: Kernel BTF (/sys/kernel/btf/vmlinux) not found."
  exit 2
fi

mkdir -p /usr/local/share/agentgate
bash "$REPO_ROOT/bpf/build_bpf.sh" /usr/local/share/agentgate/agentgate_lsm.bpf.o

if [[ -x "$REPO_ROOT/target/release/agentgate" ]]; then
  install -m 755 "$REPO_ROOT/target/release/agentgate" /usr/local/bin/agentgate
fi

cat > /etc/systemd/system/agentgate-shield.service <<EOF
[Unit]
Description=AgentGate CO-RE eBPF LSM Kernel Shield
After=local-fs.target network.target

[Service]
Type=simple
Environment=HOME=${TARGET_HOME}
ExecStart=/usr/local/bin/agentgate shield --bpf-obj /usr/local/share/agentgate/agentgate_lsm.bpf.o
Restart=on-failure
RestartSec=3
CapabilityBoundingSet=CAP_BPF CAP_PERFMON CAP_SYS_ADMIN CAP_DAC_READ_SEARCH CAP_KILL

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable agentgate-shield.service
systemctl restart agentgate-shield.service
systemctl status --no-pager agentgate-shield.service | head -n 12
echo ""
echo "AgentGate Kernel Shield enabled! Check status anytime with: agentgate shield --status"
