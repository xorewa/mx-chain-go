#!/usr/bin/env bash
# Offline nativeRuntimeLimit checks. This script starts no localnet.
set -euo pipefail

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
mkdir -p -- "$scratch/package/soak"
source "$root/scripts/testnet/include/terminal.sh"

accept() {
  local expected=$1 result
  result=$(nativeRuntimeLimit) || { printf 'FAIL accept %s\n' "$expected"; exit 1; }
  [[ $result == "$expected" ]] || { printf 'FAIL result %s\n' "$result"; exit 1; }
}
refuse() {
  if nativeRuntimeLimit >/dev/null 2>&1; then
    printf 'FAIL refused profile=%s seconds=%s\n' "${LOCALNET_RUNTIME_PROFILE:-legacy}" "$LOCALNET_MAX_SECONDS"
    exit 1
  fi
}
seal() {
  printf '%s\n' "$LOCALNET_MAX_SECONDS" > "$LOCALNET_SOAK_PROFILE_FILE"
  LOCALNET_SOAK_PROFILE_SHA256=$(sha256sum -- "$LOCALNET_SOAK_PROFILE_FILE")
  LOCALNET_SOAK_PROFILE_SHA256=${LOCALNET_SOAK_PROFILE_SHA256%% *}
  printf '%s\n' "$LOCALNET_RUNTIME_PROFILE" > "$LOCALNET_RUNTIME_SCOPE_FILE"
  LOCALNET_RUNTIME_SCOPE_SHA256=$(sha256sum -- "$LOCALNET_RUNTIME_SCOPE_FILE")
  LOCALNET_RUNTIME_SCOPE_SHA256=${LOCALNET_RUNTIME_SCOPE_SHA256%% *}
}

unset LOCALNET_RUNTIME_PROFILE LOCALNET_SOAK_PROFILE_FILE LOCALNET_SOAK_PROFILE_SHA256 || true
LOCALNET_MAX_SECONDS=3600; accept 3600s
LOCALNET_MAX_SECONDS=3601; refuse
LOCALNET_RUNTIME_PROFILE=ordinary
LOCALNET_MAX_SECONDS=600; accept 600s
LOCALNET_MAX_SECONDS=601; refuse
LOCALNET_RUNTIME_PROFILE=op01
LOCALNET_MAX_SECONDS=3600; accept 3600s
LOCALNET_MAX_SECONDS=3601; refuse
printf 'PASS ordinary, OP01 and legacy boundaries\n'

NATIVE_CONFIG_PREFLIGHT=1
TESTNETDIR="$scratch/package"
LOCALNET_SOAK_PROFILE_FILE="$TESTNETDIR/soak/runtime-seconds"
LOCALNET_RUNTIME_SCOPE_FILE="$TESTNETDIR/soak/runtime-scope"
LOCALNET_RUNTIME_PROFILE=soak
LOCALNET_MAX_SECONDS=21279; seal; accept 21279s
LOCALNET_MAX_SECONDS=21280; seal; refuse
LOCALNET_MAX_SECONDS=6000; seal
LOCALNET_RUNTIME_PROFILE=package-u; refuse
LOCALNET_RUNTIME_PROFILE=soak
printf 'PASS soak boundary\n'

LOCALNET_RUNTIME_PROFILE=package-u
LOCALNET_MAX_SECONDS=6000; seal
[[ $LOCALNET_SOAK_PROFILE_SHA256 == 46251acfc71ec25370b9130041437638dd8bb98c6ce57a89d869f39d826358d5 ]]
accept 6000s
LOCALNET_MAX_SECONDS=6001; seal; refuse
LOCALNET_MAX_SECONDS=5999; seal; refuse
LOCALNET_MAX_SECONDS=6000; seal
LOCALNET_RUNTIME_PROFILE=soak; refuse
LOCALNET_RUNTIME_PROFILE=package-u
printf 'PASS Package U exact 6000 and cap+1 refusal\n'

LOCALNET_MAX_SECONDS=6000; seal
unset LOCALNET_SOAK_PROFILE_SHA256
refuse
LOCALNET_SOAK_PROFILE_SHA256=$(printf '%064d' 0)
refuse
seal
printf 'changed\n' > "$LOCALNET_SOAK_PROFILE_FILE"
refuse
seal
rm -- "$LOCALNET_SOAK_PROFILE_FILE"
refuse
printf '6000\n' > "$scratch/outside"
ln -s -- "$scratch/outside" "$LOCALNET_SOAK_PROFILE_FILE"
refuse
rm -- "$LOCALNET_SOAK_PROFILE_FILE"
seal
NATIVE_CONFIG_PREFLIGHT=0; refuse
NATIVE_CONFIG_PREFLIGHT=1
LOCALNET_SOAK_PROFILE_FILE="$scratch/outside"; refuse
LOCALNET_SOAK_PROFILE_FILE="$TESTNETDIR/soak/runtime-seconds"
unset LOCALNET_RUNTIME_SCOPE_SHA256
refuse
seal
printf 'soak\n' > "$LOCALNET_RUNTIME_SCOPE_FILE"
refuse
seal
rm -- "$LOCALNET_RUNTIME_SCOPE_FILE"
refuse
printf 'PASS missing, mismatched, altered and unsealed profiles refused\n'
