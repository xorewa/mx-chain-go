#!/usr/bin/env bash
# Inherited positive ordinary integration tests; fresh isolated process per mode.
set -euo pipefail
mode=${1:?normal or race required}
output=${2:?new output directory required}
case "$mode" in
  normal) flags=() ;;
  race) flags=(-race) ;;
  *) exit 2 ;;
esac
subject=$(git rev-parse HEAD)
test "$subject" = "${GITHUB_SHA:-$subject}"
mkdir "$output"
mkdir "$output/portable"
roster=.github/coverage/ordinary/standard-token/roster.json
coverpkgs=$(python3 -B - "$roster" .github/coverage/ordinary/node-direct-race/selectors-r28.json <<'PYCODE'
import json,sys
packages=json.load(open(sys.argv[1]))['node']
module='github.com/multiversx/mx-chain-go/'
expected=[module+p['package'] for p in json.load(open(sys.argv[2]))['packages']]
if (not packages or len(packages)!=len(set(packages))
        or len(expected)!=len(set(expected)) or set(packages)!=set(expected)):
    raise ValueError("invalid Node roster: must match the complete direct selector package set")
print(','.join(packages))
PYCODE
)
run_group() {
  local id=$1 package=$2 fixture=$3
  shift 3
  local roots=("$@") raw="$output/$id" portable="$output/portable/$id"
  mkdir "$raw" "$portable" || return 1
  local pattern status=0 receipt=0 profile=0
  pattern=$(IFS='|'; printf '^(%s)$' "${roots[*]}")
  go test "${flags[@]}" -p=1 -json -count=1 -timeout=10m \
    -covermode=atomic -coverpkg="$coverpkgs" -coverprofile="$raw/coverage.out" \
    -run "$pattern" "./$package" > "$raw/events.jsonl" 2> "$raw/stderr" || status=$?
  printf '%s\n' "$status" > "$portable/test.exit" || return 1
  local expects=() root
  for root in "${roots[@]}"; do expects+=(--expect "$root"); done
  python3 -B .github/ci/named_test_receipt.py --events "$raw/events.jsonl" \
    --package "github.com/multiversx/mx-chain-go/$package" "${expects[@]}" --exit-code "$status" \
    > "$raw/receipt.json" || receipt=$?
  printf '%s\n' "$receipt" > "$portable/receipt.exit" || return 1
  if (( receipt == 0 )); then
    cp "$raw/receipt.json" "$portable/receipt.json" || return 1
  fi
  # Do not upload raw events, stderr, or unchecked file paths. Only validate
  # and retain numeric compiler coordinates under the fixed public roster.
  python3 -B - "$raw" "$portable" "$subject" "$mode" "$roster" "$fixture" "$package" "${roots[@]}" <<'PYCODE' || profile=$?
import hashlib,json,pathlib,re,sys
raw,portable=map(pathlib.Path,sys.argv[1:3]); subject,mode,roster,fixture,package=sys.argv[3:8]; roots=sys.argv[8:]
paths=('go.mod','go.sum',roster,fixture,'integrationTests/testInitializer.go','integrationTests/mock/roundHandlerMock.go')
sha=lambda p: hashlib.sha256(pathlib.Path(p).read_bytes()).hexdigest()
def require(ok,message):
    if not ok: raise ValueError(message)
require((portable/'test.exit').read_text().strip()=='0' and (portable/'receipt.exit').read_text().strip()=='0','test or receipt failed')
packages=set(json.load(open(roster))['node']);data=(raw/'coverage.out').read_bytes();lines=data.decode('ascii').splitlines()
require(len(lines)>1 and lines[0]=='mode: atomic','missing atomic profile')
coordinates={}
for line in lines[1:]:
    m=re.fullmatch(r'([^:]+/[A-Za-z0-9_.-]+\.go):(\d+)\.(\d+),(\d+)\.(\d+) (\d+) (\d+)',line)
    require(m is not None,"invalid profile coordinate")
    filename=m[1];start=(int(m[2]),int(m[3]));end=(int(m[4]),int(m[5]));width=int(m[6]);count=int(m[7])
    require(filename.rpartition('/')[0] in packages and min(*start,*end)>0 and start<=end,'unexpected source or invalid span')
    key=(filename,start,end)
    require(key not in coordinates or coordinates[key]==width,"inconsistent statement weight")
    coordinates[key]=width
(portable/'coverage.out').write_bytes(data)
provenance={'subject':subject,'mode':mode,'package':package,'roots':roots,'fixture_sha256':{p:sha(p) for p in paths},
            'events_sha256':sha(raw/'events.jsonl'),'profile_sha256':sha(raw/'coverage.out'),
            'scope':'inherited ordinary integration; mixed runtime package profile, not full ordinary-only scope or issuer-isolation qualification'}
(portable/'provenance.json').write_text(json.dumps(provenance,indent=2)+'\n')
PYCODE
  printf '%s\n' "$profile" > "$portable/profile.exit" || return 1
  test "$status" = 0 && test "$receipt" = 0 && test "$profile" = 0
}
status=0
run_group fungible integrationTests/vm/esdt/process integrationTests/vm/esdt/process/esdtProcess_test.go \
  TestESDTIssueAndTransactionsOnMultiShardEnvironment TestESDTIssueAndSelfTransferShouldNotChangeBalance || status=1
run_group nft-sft integrationTests/vm/esdt/nft/esdtNFT integrationTests/vm/esdt/nft/esdtNFT/esdtNft_test.go \
  TestESDTNonFungibleTokenCreateAndBurn TestESDTSemiFungibleTokenCreateAddAndBurn \
  TestESDTNonFungibleTokenTransferSelfShard TestESDTSemiFungibleTokenTransferCrossShard || status=1
exit "$status"
