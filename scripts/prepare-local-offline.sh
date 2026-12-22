#!/usr/bin/env bash
# One-time online preparation for 100% offline local development, testing, and debugging on Linux/macOS.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

SKIP_COMPILE_CHECK=0
for arg in "$@"; do
  case "$arg" in
    --skip-compile-check) SKIP_COMPILE_CHECK=1 ;;
    -h|--help)
      echo "Usage: $0 [--skip-compile-check]"
      exit 0
      ;;
    *)
      echo "Unknown option: $arg" >&2
      exit 2
      ;;
  esac
done

echo "=== Singularity Local Offline Preparation (POSIX) ==="
echo "Repo root: $REPO_ROOT"

missing=()
for cmd in git cargo rustc python3 node rustfmt; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    missing+=("$cmd")
  fi
done
if (( ${#missing[@]} > 0 )); then
  echo "ERROR: Missing required tools on PATH: ${missing[*]}" >&2
  exit 1
fi

echo "[1/3] Caching Rust dependencies locally (cargo fetch --locked)"
cargo fetch --locked

echo "[2/3] Checking JS syntax and Windows-only Rust parsing"
node --check crates/singularity-ui/assets/ui/app.js
rustfmt --edition 2021 --emit stdout \
  crates/singularity-ui/src/cef_runtime.rs \
  crates/singularity-ui/src/server/windows_state.rs \
  crates/singularity-ui/src/server/windows_loop.rs >/dev/null
python3 -m py_compile scripts/offline-test-server.py

if (( SKIP_COMPILE_CHECK == 0 )); then
  echo "[3/3] Verifying offline compilation (cargo test --workspace --locked --offline --no-run)"
  SINGULARITY_OFFLINE_DEBUG=1 cargo test --workspace --locked --offline --no-run
else
  echo "[3/3] Skipping offline compile check"
fi

echo ""
echo "=== Local offline environment is READY ==="
echo "Next agent commands (100% offline):"
echo "  ./scripts/debug-offline.sh test"
echo "  ./scripts/debug-offline.sh test --crate singularity-ui --filter offline"
echo "  ./scripts/debug-offline.sh verify"
echo "  ./scripts/debug-offline.sh lab"
echo "  ./scripts/debug-offline.sh clean"
echo "Full guide: .agent/LOCAL_OFFLINE_DEBUG.md"
