#!/usr/bin/env bash
# 100% offline build, test, verify, and loopback test-lab helper for Linux/macOS.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

MODE="${1:-test}"
if (( $# > 0 )); then
  shift
fi

PROFILE="release-fast"
CRATE=""
FILTER=""
PORT="4173"
ROAMING_DIR="$REPO_ROOT/.debug-offline/profile"

while (( $# > 0 )); do
  case "$1" in
    --profile) PROFILE="$2"; shift 2 ;;
    --crate) CRATE="$2"; shift 2 ;;
    --filter) FILTER="$2"; shift 2 ;;
    --port) PORT="$2"; shift 2 ;;
    --roaming-dir) ROAMING_DIR="$2"; shift 2 ;;
    -h|--help)
      echo "Usage: $0 [test|build|verify|lab|clean] [--profile dev|release-fast|release] [--crate name] [--filter expr] [--port 4173] [--roaming-dir /abs/path]"
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 2
      ;;
  esac
done

case "$MODE" in
  clean)
    rm -rf "$REPO_ROOT/.debug-offline"
    echo "[clean] Removed $REPO_ROOT/.debug-offline"
    ;;
  lab)
    exec python3 scripts/offline-test-server.py --port "$PORT"
    ;;
  test)
    node --check crates/singularity-ui/assets/ui/app.js
    python3 -m py_compile scripts/offline-test-server.py
    rustfmt --edition 2021 --emit stdout \
      crates/singularity-ui/src/cef_runtime.rs \
      crates/singularity-ui/src/server/windows_state.rs \
      crates/singularity-ui/src/server/windows_loop.rs >/dev/null
    CARGO_ARGS=(test --offline --locked)
    if [[ -n "$CRATE" ]]; then
      CARGO_ARGS+=(-p "$CRATE")
    else
      CARGO_ARGS+=(--workspace)
    fi
    if [[ -n "$FILTER" ]]; then
      CARGO_ARGS+=("$FILTER")
    fi
    echo "[test] cargo ${CARGO_ARGS[*]}"
    SINGULARITY_OFFLINE_DEBUG=1 cargo "${CARGO_ARGS[@]}"
    ;;
  build)
    if [[ "$PROFILE" == "dev" || "$PROFILE" == "debug" ]]; then
      cargo build --offline --locked --bin singularity
    else
      cargo build --offline --locked --profile "$PROFILE" --bin singularity
    fi
    ;;
  verify)
    if [[ "$PROFILE" == "dev" || "$PROFILE" == "debug" ]]; then
      cargo build --offline --locked --bin singularity
      BIN="$REPO_ROOT/target/debug/singularity"
    else
      cargo build --offline --locked --profile "$PROFILE" --bin singularity
      BIN="$REPO_ROOT/target/$PROFILE/singularity"
    fi
    mkdir -p "$ROAMING_DIR"
    export SINGULARITY_OFFLINE_DEBUG=1
    export SINGULARITY_CEF_VERBOSE=1
    export SINGULARITY_ALLOW_LOCAL_KEYFILE_FALLBACK="${SINGULARITY_ALLOW_LOCAL_KEYFILE_FALLBACK:-1}"
    "$BIN" --debug-offline --roaming-dir "$ROAMING_DIR" --verify-only
    ;;
  *)
    echo "Unknown mode: $MODE (expected test|build|verify|lab|clean)" >&2
    exit 2
    ;;
esac
