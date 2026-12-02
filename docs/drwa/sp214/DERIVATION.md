# SP2-14 FINAL-1 public configuration expected model — v1

**Status:** producer-independent derivation from immutable inputs, ready
for competent independent review; not yet reviewed/admitted. The simulator
producer's case output was not read or executed. The public configuration
oracle is not a native-state oracle or an authorization to run FINAL-1.
No private paths or configuration contents outside the named public groups
are supplied.

## Identity and provenance

| Input | Exact identity and selection |
|---|---|
| Simulator | `12b79ab5dd327a7ef8605eb0ef571715d55f3f62`, coordinator-selected. All 123 tracked regular files at that commit, names relative to its root. |
| Node | `e5ddc37e955005869b16429b866a9f6eae457ff9`; simulator `go.mod:196` names the replacement pseudo-version ending in e5ddc37e9550; `go.sum:703–704` binds its module/checksum. |
| Common | `f15e7a9fce708a937ffbff92749ac22b7cb61e12`; simulator `go.mod:198`, `go.sum:707–708`, and the same replacement in the selected node `go.mod`. |
| Proxy | `1d2aeee78423ea77b66ca7182445fb94115e6c4b`; simulator `go.mod:11` selects version v1.5.1 with no replacement, `go.sum:484–485`. The local proxy object is also the historical fixture's proxy (historical-fixture.json:7), but identity is independently verified: hashing all 284 regular tracked blobs under prefix `github.com/multiversx/mx-chain-proxy-go@v1.5.1/` reproduces the selected module checksum `h1:YM8sLh3pQ1pLFciMvIhLWwcLhNLtQ4dq6vkWQe0JKSM=` exactly. This is the simulator dependency, not a native deployment proxy. |

Approved Plan L541, L528 and qualification specification L273/L347
require exact selected source and independent bounded expected results;
the Plan SHA-256 is
`09bd4d5928d216a608617473125b8005a5ee648320f6d4a451a6016b4f836076`,
qualification specification SHA-256
`2cbdf029623bcc3e454ec53ecbdd2fb185d6574c1d74f11992365ac596943722`.
The public data schema and names are the simulator's exact
`qualification/sp214/public-expected-data.md:8–37`; the input and oracle
gates remain in force.

## Public configuration and acquisition derivation

The code reads only committed Git blobs. It uses Python's independent
TOML parser for the five named sections, explicitly checks complete
typed field sets, applies the two reviewed public VM overrides and
the case-specified chain ID, and serializes exact values to sorted,
compact JSON. The full legacy TOML contains unrelated multiline inline
tables outside these public groups; only the five exact, unique table
sections are parsed. No product loader, simulator comparator, or
simulator-observed data contributes to the expected values.

All file references below are at the exact commits above. Linux/amd64
configuration assumptions: node `node/customConfigsDefault.go:1–14`
does not alter groups. On another architecture the expected model must
be reviewed for that target. Node `testscommon/realConfigsHandling.go:
17–41,94–120` loads the copied main config, modifies unrelated fields,
and places the gas schedule directory beneath the copied config.
`node/chainSimulator/configs/configs.go:78–85,114–177,182–220,245–258`
shows the local assembly transformations, including StartInEpoch=false,
case override invocation and other non-public-group modifications.

| Public group | Exact source of native field census and values | Expected differences |
|---|---|---|
| Hasher | node `config/config.go:95–98`; `cmd/node/config/config.toml:888–889`, Type=blake2b. | None. |
| Marshalizer | node `config/config.go:100–105`; `cmd/node/config/config.toml:897–904`, Type=gogo protobuf, SizeCheckDelta=10. | None. |
| VMExecution | node `config/config.go:645–657`; `cmd/node/config/config.toml:981–989`: Timeout=10000, passthrough=false, entire one-element address array and version array (start epoch 0). Exact field names from native type. | U06-6 version string v1.5; U06-7 replaces the complete array with start epoch 0/version 1.5. |
| VMQuerying | node `config/config.go:659–663` embeds the execution shape and adds NumConcurrentVMs; `cmd/node/config/config.toml:991–1000` (1 VM, all embedded fields). | Same version change as execution. |
| VMGasConfig | node `config/config.go:665–669`; `cmd/node/config/config.toml:1002–1006`, shard 1500000000, meta 0. | None. |
| General | node `cmd/node/config/config.toml:10–19` is the original, but node `node/chainSimulator/configs/configs.go:84,139–144,166–169` sets local chain and disables epoch start. Simulator case `pkg/proxy/configs/qual_sp214_selected_config_qualification_test.go:36–39` supplies final ChainID synthetic-sp214. | U06-7 synthetic-sp214-cli, both StartInEpochEnabled=false. |

U06-7 default VM overrides are simulator
`cmd/chainsimulator/config/nodeOverrideDefault.toml:2–12` (VM fields
L6–7). Other entries affect groups outside this oracle. The user's
synthetic final chain ID is from the committed case input at
`pkg/proxy/configs/qual_sp214_cli_binding_test.go:132–145`.
Override ordering is simulator `config/overrideConfigsHandler.go:15–28`
and native node `config/overridableConfig/configOverriding.go:42–78`.
These are source contracts, not empirical outputs.

Gas: node `node/chainSimulator/configs/configs.go:155–158,174–177,
508–543` chooses highest numeric version and returns joined path.
The selected tree's regular candidates are `gasSchedules/gasScheduleV1.toml`
through `gasScheduleV9.toml`, so the expected member in both cases is
`gasSchedules/gasScheduleV9.toml`; content SHA-256 from that exact blob
is `817be1f854faf9082f9f254a3596bfb7ee409fae1b5fc82ad2bbbaedd804b230`.

Acquisition is separate from in-process assembly: simulator
`pkg/proxy/configs/qual_sp214_cli_binding_test.go:69–90,106–130`
selects the two source directories and two input files, checks complete
copy and pins. Node tree: `cmd/node/config` (39 regular files); proxy
tree: `cmd/proxy/config` (18 regular files), defined by simulator
`pkg/proxy/configs/qual_sp214_proxy_binding_test.go:20,28–46,70–97`.
Git object enumeration with relative path prefix removed and per-blob
SHA-256, sorted names, hex digest + two spaces + name + newline, followed
by SHA-256/base64 (Hash1), independently reproduces tree expectations.
Source hash uses the same relation over all simulator committed files,
matching the required census in
`pkg/proxy/configs/qual_sp214_case_gate_test.go:65–79,124–175`.
Nonregular or ambiguous paths are rejected. Inputs
`cmd/chainsimulator/config/config.toml` and `nodeOverrideDefault.toml`
are hashed separately as complete blobs (CLI L70–71). Canonical group
digest rules are public-expected-data.md:26–35, public comparator
`pkg/proxy/configs/qual_sp214_public_oracle_test.go:131–171`.

### Artifact and reproduction

`sp214-public-config-oracle-v1.json` SHA-256:
`74c629bac7d5ae357d2c83d9a88d5e75a37401e54495b72a9640546a7644a0ee`.

From any local checkout holding the four immutable objects:

```sh
python3 -B derive_public_oracle.py SIMULATOR_REPO NODE_REPO COMMON_REPO PROXY_REPO |
  cmp - sp214-public-config-oracle-v1.json
```

A competent independent reviewer must confirm every input and expectation
and the oracle-file digest before execution/admission. The artifact binds
only the nominated simulator commit; a later simulator change needs
rederivation and review.

## G17.03 expected native assembly and isolation (separate model)

Scope is ordinary local factory/data-state isolation only, not regulated
transaction qualification. Plan L541 and qualification L273 limit simulator
evidence to deterministic eligible integration. SP2-14 tracker records
G17.03 actual factory/native/live-state assembly as held pending source/tool
admission and the restricted bootstrap/native-factory race carries. These
are not waived by the public oracle.

Inputs are the exact fixture arguments in simulator
`pkg/proxy/configs/qual_sp214_native_assembly_test.go:34–50,78–84,134–145,
155–175,181–191`, not observed results: three execution shards plus
metachain, one node per shard, initial round 7, one empty bootstrap block,
no REST listener, synthetic chain ID, SHA-256 hasher, ordinary ESDT active
from epoch 0, two generated funded fixture wallet identities, ordinary
EGLD amount one, source's current nonce, minimum gas price and fixed test
gas limit. Generated addresses/root bytes are symbolic parameters, not
guessed constants; exact state is defined relationally below.

| Model state and action | Independent expectation and invariant | Source basis (selected node unless noted) |
|---|---|---|
| Invalid initial configuration (absent/malformed) | Constructor refuses, publishes no instance. | `node/chainSimulator/chainSimulator.go:95–145`; `testscommon/realConfigsHandling.go:17–41`. |
| Accepted genesis; before current block root established | API dry-run cannot publish an execution success; failed simulation result, missing-root reason, live root/journal unchanged. | `state/accountsDBApi.go:37–54`; `process/transactionEvaluator/transactionSimulator.go:121–183`. |
| One empty block | Four shard handlers, round 8, no REST; synthetic ChainID and standard SHA-256 of probe; required block processor, hook, evaluator, genesis header exist, live hook uses its own node accounts. | `node/chainSimulator/chainSimulator.go:103–150,327–339`; `node/chainSimulator/components/api/noApiInterface.go:7–15`; fixture inputs L37–49, L94–118. |
| Ready, ordinary dry-run with current nonce, sufficient fixture funds and valid recipient; repeat to self or second wallet | Successful dry-run; no live debit, transfer, nonce increment, journal or other shard/peer-root change. Each invocation sees the same base state. | Native ordinary transaction checks `process/transaction/baseProcess.go:132–149`; simulator-only processing `process/transactionEvaluator/transactionSimulator.go:121–183`; `factory/processing/txSimulatorProcessComponents.go:34–65,76–90`; `process/transactionEvaluator/transactionEvaluator.go:100–110,171–176`. |
| Query through native meta resolver (invalid address/function or missing/absent token argument) | Missing address/function distinguished as respective API failures; System-SC invalid argument count or absent token yields UserError. No live state change in any case. | `process/smartContract/scQueryService.go:163–179`; `vm/systemSmartContracts/esdt.go:1369–1388,2654–2662`. |
| Two independent concurrent read-only dry runs of valid same-base transaction | Both see original nonce and return success independently; serializable ephemeral cache access; no live mutation. | `process/transactionEvaluator/transactionEvaluator.go:101–110,171–176`; `process/transactionEvaluator/transactionSimulator.go:126–149`. |

For every dry-run/query: invariant
`(roots[meta,0,1,2].user, roots[meta,0,1,2].peer, respective journal lengths, sender nonce, sender balance) = pre-action tuple`.
Source and receiver wallet identities and numeric funding/nonce values are
fixture parameters. The reference does not calculate concrete trie roots
or require equality across shards. The prelude is a distinct state change;
isolation checks are relative to its resulting all-store snapshot. Native
ordinary nonce mismatches refuse without publication (baseProcess.go
L143–147). Repetition and concurrency cannot change the snapshot.

Progress model: valid admitted configuration → genesis → one empty-block
prelude → all eligible read-only actions can finish with an explicit
result or refusal, preserving snapshot. Invalid config is a terminal
refusal; pre-root refusal has a one-block conditional continuation. No
external consensus, persistence restart, real provider/authority/DRWA
state, or broad simulator-eligible scenario credit is claimed. Actual
admitted workspace hashes, selected VM library and source/tool and
restricted race disposition are still required under SP2-81C/SP2-14's
pre-case gate. No G17.03 execution or independent review is reported here.
