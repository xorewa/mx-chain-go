#!/usr/bin/env bash
# DRWA local-devnet control for original and cold persisted startup. The
# existing native start, health and stop scripts retain launch authority.
set -euo pipefail
# The selected source tree is checked byte-for-byte before cold planning.
# Imported helpers must not leave bytecode inside that pinned tree.
export PYTHONDONTWRITEBYTECODE=1
scripts_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
mode=${1:-}
shift || :
case "$mode" in
  seal-captures)
    exec python3 -B "$scripts_dir/include/drwa_persisted.py" seal-receipts "$@" ;;
  seal-captures-live)
    exec python3 -B "$scripts_dir/include/drwa_persisted.py" seal-live "$@" ;;
  prepare-persisted)
    exec python3 -B "$scripts_dir/include/drwa_persisted.py" prepare "$@" ;;
  cold-plan)
    exec python3 -B "$scripts_dir/include/drwa_cold_view.py" plan "$@" ;;
  cold-run)
    exec python3 -B "$scripts_dir/include/drwa_cold_view.py" run "$@" ;;
  start-original|start-persisted)
    [[ $# == 1 && $1 =~ ^[0-9a-f]{64}$ ]] || {
      printf '%s\n' 'start requires one sealed package SHA-256' >&2
      exit 2
    }
    : "${NATIVE_DRWA_STARTUP_RECORD:?pinned startup anchor required}"
    : "${NATIVE_DRWA_OVERLAY:?pinned overlay required}"
    export NATIVE_CONFIG_PREFLIGHT=1
    if [[ $mode == start-persisted ]]; then
      export NATIVE_DRWA_CONFIG_VARIANT=persisted
    else
      export NATIVE_DRWA_CONFIG_VARIANT=original
    fi
    exec "$scripts_dir/start.sh" --expect-package-sha256 "$1" ;;
  health)
    [[ $# == 0 ]] || exit 2
    export NATIVE_CONFIG_PREFLIGHT=1
    exec "$scripts_dir/health.sh" ;;
  stop)
    [[ $# == 0 ]] || exit 2
    export NATIVE_CONFIG_PREFLIGHT=1
    exec "$scripts_dir/stop.sh" ;;
  *)
    printf '%s\n' 'usage: drwa_run.sh {seal-captures-live|seal-captures|prepare-persisted|cold-plan|cold-run|start-original|start-persisted|health|stop} ...' >&2
    exit 2 ;;
esac
