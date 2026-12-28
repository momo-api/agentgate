#!/usr/bin/env bash
set -euo pipefail

# Optional companion egress firewall setup for Linux (Ubuntu / Debian).
# OpenSnitch (GPL-3.0) runs as an independent OS process alongside AgentGate (Apache-2.0)
# to provide per-process outbound network approval prompts (similar to Little Snitch / LuLu).

if [[ "$(uname -s)" != "Linux" ]]; then
  echo "This script is for Linux (Ubuntu/Debian). On macOS, consider LuLu or Little Snitch."
  exit 1
fi

if ! command -v apt-get >/dev/null 2>&1; then
  echo "apt-get not found. Install OpenSnitch from https://github.com/evilsocket/opensnitch/releases"
  exit 1
fi

echo "Installing OpenSnitch daemon and desktop UI..."
sudo apt-get update
sudo apt-get install -y opensnitch python3-opensnitch-ui
sudo systemctl enable --now opensnitch

echo ""
echo "Done. Launch 'opensnitch-ui' from your desktop menu to receive per-process outbound prompts."
echo "Re-run 'agentgate audit' to confirm egress-firewall reports OK."
