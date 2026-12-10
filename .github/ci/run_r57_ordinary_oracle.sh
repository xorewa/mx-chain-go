#!/usr/bin/env bash
# Run from the repository/candidate root using the pinned local Go toolchain
# and offline loopback-only environment. This never changes production code.
set -euo pipefail
usage() { echo "usage: $0 capture OUTPUT_DIR | compare BASELINE_DIR OUTPUT_DIR" >&2; exit 2; }
case "${1:-}" in
  capture) [[ $# == 2 ]] || usage; out=$2; baseline= ;;
  compare) [[ $# == 3 ]] || usage; baseline=$(realpath "$2"); out=$3 ;;
  *) usage ;;
esac
[[ "$(go env GOVERSION)" == go1.26.11 ]] || { echo "Go 1.26.11 required" >&2; exit 2; }
[[ ! -e "$out" ]] || { echo "output directory must not exist" >&2; exit 2; }
mkdir -p "$out"
out=$(realpath "$out")
export R57_ORACLE_OUTPUT="$out/shard.json"
export R57_ORACLE_VM_OUTPUT="$out/vm.json"
export R57_ORACLE_FACTORY_OUTPUT="$out/factory.json"
go test -p 4 -count=1 ./integrationTests ./integrationTests/vm/txsFee ./factory/processing -run '^TestR57Ordinary(ByteOracle|NativeVMOracle|FactoryFinalityOracle)$' -v > "$out/tests.log" 2>&1 || { cat "$out/tests.log" >&2; exit 1; }
for name in shard vm factory; do
  [[ -s "$out/$name.json" ]] || { echo "missing oracle receipt: $name" >&2; exit 1; }
done
(cd "$out"; sha256sum shard.json vm.json factory.json > SHA256SUMS)
if [[ -n "$baseline" ]]; then
  mismatch=0
  for name in shard vm factory; do
    if ! cmp "$baseline/$name.json" "$out/$name.json"; then
      echo "ordinary oracle mismatch in $name" >&2
      mismatch=1
    fi
  done
  [[ $mismatch == 0 ]] || exit 1
  echo "All three canonical receipts match byte for byte."
fi
cat "$out/SHA256SUMS"
