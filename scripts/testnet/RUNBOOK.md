# DRWA local devnet with cold persisted restart

This is a synthetic, loopback-only local devnet. The original run uses the
existing deploy package builder and grant publisher. The DRWA helper under
`scripts/testnet/drwa_run.sh` seals each native capture receipt while its
original node is running, prepares separate persisted configs, and plans a
cold session from the stopped role state. A cold run requires a separately
reviewed package seal and launch authority. Do not run transactions or faults.

## Source selection

Use the exact published xorewa Node and Deploy commits selected by Lane A for
the run. **Stop if either published commit is not supplied.** The local review
commits and the last published D16 source are listed in the lane's return; they
are not a substitute for the final published Round 48 commit. The Node commit
must include the native receipt and this launcher. The Deploy commit must pin
that exact Node commit in `operator/localnet/package/node-pin.json` and its
module locks. Do not use a working-tree copy of either script. The package
builder archives the selected Node tree into `pinned/node-source`; the cold
planner and runner check that directory against the selected Git tree in the
manifest. Use the builder's selected Proxy and material source commits.

## Original generation

Set `NODE_COMMIT`, `DEPLOY_COMMIT`, `NODE_REPO`, `DEPLOY_REPO`, `PROXY_REPO`, `MATERIAL_REPO`,
`PROXY_COMMIT`, `MATERIAL_COMMIT`, `ASSEMBLY`, and fresh `ORIGINAL_WORK` to
absolute paths or exact commits. Set `DRWA_PROGRAMME_ROOT` to the active
programme root for the deploy process-scope guard. Confirm the deploy checkout is clean at the
selected published commit. Use the deploy builder's documented module caches.
The D16 tag is needed only if a separately selected qualification run calls
for it; this devnet recipe uses the ordinary Node build.

```sh
test "$(git -C "$DEPLOY_REPO" rev-parse HEAD)" = "$DEPLOY_COMMIT"
test "$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["commit"])' "$DEPLOY_REPO/operator/localnet/package/node-pin.json")" = "$NODE_COMMIT"
bash "$DEPLOY_REPO/operator/localnet/package/assemble.sh" "$ASSEMBLY" "$NODE_REPO" "$PROXY_REPO" "$PROXY_COMMIT" "$MATERIAL_REPO" "$MATERIAL_COMMIT"
```

Review and seal the exact manifest and native package, then obtain separate
launch authority. Complete the deploy window and preflight under its own
runbook. Start the receipt collector **before** the admitted original session;
it must finish while all twelve original roles still run. The values below
are checked against the reviewed manifest. Set `MANIFEST_SHA256` and
`ORIGINAL_PACKAGE_SHA256` from the independent owner admission, never from a
fresh hash of mutable package files.

```sh
set -euo pipefail
MANIFEST="$ASSEMBLY/manifest.json"
test "$(sha256sum "$MANIFEST" | cut -d' ' -f1)" = "${MANIFEST_SHA256:?owner manifest pin required}"
ORIGINAL_ANCHOR=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["operator_env"]["NATIVE_DRWA_STARTUP_RECORD"])' "$MANIFEST")
test "$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["native_package_identity"]["sha256"])' "$MANIFEST")" = "${ORIGINAL_PACKAGE_SHA256:?owner package pin required}"
NODE_BINARY="$ASSEMBLY/package/node/node"
DRWA="$ASSEMBLY/pinned/node-source/scripts/testnet/drwa_run.sh"
bash "$DEPLOY_REPO/operator/localnet/package/run.sh" session "$ASSEMBLY" "$ORIGINAL_WORK" "$ORIGINAL_PACKAGE_SHA256" &
SESSION_PID=$!
START_TARGET=$(python3 "$DEPLOY_REPO/operator/localnet/package/staged-window.py" start-target "$ASSEMBLY")
NOW=$(date +%s)
if (( START_TARGET > NOW + 10 )); then sleep "$((START_TARGET-NOW-10))"; fi
kill -0 "$SESSION_PID"
CAPTURE_FIFO="$ASSEMBLY/.capture-pin.fifo"
mkfifo "$CAPTURE_FIFO"
bash "$DRWA" seal-captures-live --original-anchor "$ORIGINAL_ANCHOR" --node-binary "$NODE_BINARY" --session-work "$ORIGINAL_WORK" --output "$ASSEMBLY/original-capture-pins.json" --timeout-seconds 900 > "$CAPTURE_FIFO" &
CAPTURE_PID=$!
CAPTURE_SHA256=$(cat "$CAPTURE_FIFO")
rm "$CAPTURE_FIFO"
wait "$CAPTURE_PID"
[[ $CAPTURE_SHA256 =~ ^[0-9a-f]{64}$ ]]
wait "$SESSION_PID"
```

The collector checks the live node executable, selected startup argument and
role log writer before sealing the native receipt. A missing receipt refuses
the inventory. Confirm the deploy session's clean shutdown before proceeding.
Keep `CAPTURE_SHA256` in this shell for the next steps. It came from the live
collector; do not recalculate it from a later inventory or database read.

## Cold persisted session

Use a fresh `COLD_WORK` and retain the original work and package. Preparing
the persisted record checks the retained bytes against the original receipt
and writes separate `*_persisted.toml` configs. It never edits the original
startup record or configs.

```sh
PERSISTED_ANCHOR=$(bash "$DRWA" prepare-persisted --original-anchor "$ORIGINAL_ANCHOR" --capture-inventory "$ASSEMBLY/original-capture-pins.json" --capture-inventory-sha256 "$CAPTURE_SHA256" --retained-state-root "$ORIGINAL_WORK/view-node_working_dirs" --output "$ASSEMBLY/package/node/config/drwa-startup-record-persisted.json")
COLD_SELECTION=$(bash "$DRWA" cold-plan --manifest "$MANIFEST" --manifest-sha256 "$MANIFEST_SHA256" --prior-work "$ORIGINAL_WORK" --inventory "$ASSEMBLY/original-capture-pins.json" --inventory-sha256 "$CAPTURE_SHA256" --anchor "$PERSISTED_ANCHOR" --work "$COLD_WORK")
COLD_PLAN_SHA256=$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["plan_sha256"])' "$COLD_SELECTION")
COLD_PACKAGE_SHA256=$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["package_sha256"])' "$COLD_SELECTION")
```

The node's X76 continuation handles shuffle-triggered soft restarts inside
the running session; it needs no launcher switch. The plan prints the
copied-state package SHA-256 and plan SHA-256. Review and
seal that exact new package identity; a cold run requires its own authority.
After authority is recorded, use the sealed values and an epoch beyond the
current epoch to observe shuffles through read-only role status. Each cold
plan is single use. A later cold restart uses the clean stopped `COLD_WORK`
as its prior work and a new work directory. Set `OWNER_COLD_PLAN_SHA256` and
`OWNER_COLD_PACKAGE_SHA256` from that separate authority.

```sh
test "$COLD_PLAN_SHA256" = "${OWNER_COLD_PLAN_SHA256:?owner cold plan pin required}"
test "$COLD_PACKAGE_SHA256" = "${OWNER_COLD_PACKAGE_SHA256:?owner cold package pin required}"
bash "$DRWA" cold-run --plan "$COLD_WORK/COLD_PLAN.json" --plan-sha256 "$OWNER_COLD_PLAN_SHA256" --owner-sealed "$OWNER_COLD_PACKAGE_SHA256" --target-epoch "$TARGET_EPOCH"
```
