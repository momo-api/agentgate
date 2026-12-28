#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC="$SCRIPT_DIR/agentgate_lsm.bpf.c"
OUT="${1:-$SCRIPT_DIR/agentgate_lsm.bpf.o}"

ARCH_RAW="$(uname -m)"
case "$ARCH_RAW" in
  x86_64)  TARGET_ARCH="x86" ;;
  aarch64|arm64) TARGET_ARCH="arm64" ;;
  *) TARGET_ARCH="x86" ;;
esac

if ! command -v clang >/dev/null 2>&1; then
  echo "ERROR: clang is required to compile CO-RE eBPF LSM program" >&2
  exit 2
fi

clang -O2 -g -target bpf \
  -D__TARGET_ARCH_"$TARGET_ARCH" \
  -Wall -Wextra -Werror \
  -I"$SCRIPT_DIR" \
  -c "$SRC" -o "$OUT"

echo "Built CO-RE eBPF LSM object: $OUT"
if command -v readelf >/dev/null 2>&1; then
  readelf -SW "$OUT" | grep -E "lsm/|\.BTF|\.maps" || true
fi
