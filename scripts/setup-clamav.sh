#!/usr/bin/env bash
set -euo pipefail

# Optional companion ClamAV full-signature virus database installer for Ubuntu/Debian.
# AgentGate invokes clamscan/clamdscan automatically when run with `agentgate scan --clamav`.

if ! command -v apt-get >/dev/null 2>&1; then
  echo "apt-get not found. Install ClamAV via your OS package manager."
  exit 1
fi

sudo apt-get update
sudo apt-get install -y clamav clamav-daemon
sudo systemctl enable --now clamav-freshclam
echo "ClamAV installed! Run: agentgate scan --clamav /path/to/target"
