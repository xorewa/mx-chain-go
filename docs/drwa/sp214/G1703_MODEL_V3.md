# G17.03 — native factory live-state assembly: expected model v3

**Scope:** independent expected behaviour, not execution, admission, or
acceptance. Source only: node `e5ddc37e955005869b16429b866a9f6eae457ff9`
(N), simulator `12b79ab5dd327a7ef8605eb0ef571715d55f3f62` (S),
and vmcommon `f15e7a9fce708a937ffbff92749ac22b7cb61e12` (C),
selected by N's `go.mod` replacement.
The SP2-14 tracker row (L47), independent model review, and owner decisions
164/165 establish the obligations. No simulator test file or earlier
execution output was consulted. Line references below mean immutable blobs
at N, S or C, not whichever revision is checked out. Values derived from
generated keys or roots are relations to independently selected fixture
inputs, not constants guessed from a run.

Oracle: `docs/drwa/sp214/g1703-expected-v3.json`, SHA-256
`fec652a9658b069c2162f174d5aec8493b0917dc819b3d22faf8c7ecb8a2815e`.
The later case must consume the actual expected fields for **both** profiles,
not merely authenticate some file's digest. Bind that reviewed artifact
as SP214_CASE_ORACLE, along with the accepted source/dependency/workspace,
native VM library, tool and effective configuration identities before
execution. This document does not admit any of them. An altered source,
tool, effective configuration or model needs reconciliation and review.

## Return-code surfaces (both profiles)

The assembled simulator is S `cmd/chainsimulator/main.go:218–245`
calling N's native constructor. The in-process handler is obtained by
N `node/chainSimulator/chainSimulator.go:601–606`. The following surfaces
are distinct; identifier spellings are Go names, not API strings.

| Surface | Native value / encoding | JSON binding |
|---|---|---|
| Meta facade `ExecuteSCQuery` result, `VMOutputApi.ReturnCode` | Exact string: `"ok"` or `"user error"` | Each query's `return_code`, `return_code_surface=query_facade` |
| Underlying `nodeApiResolver.ExecuteSCQuery` result, `vmcommon.VMOutput.ReturnCode` | Typed enum: `vmcommon.Ok` (0) or `vmcommon.UserError` (4) | Each query's `native_return_code_surface=query_resolver`, `native_return_code_name`, `native_return_code_value` |
| Meta facade/evaluator `SimulateTransactionExecution` result, `SimulationResultsWithVMOutput.VMOutput.ReturnCode` | Typed enum `vmcommon.Ok` (0); its `String()` is exactly `"ok"` | `meta_dry_run.expected_vm_return_code="ok"` is the String() projection, with `expected_vm_return_code_surface=dry_run_vm`, `native_return_code_name=Ok`, `native_return_code_value=0` |

N `node/external/nodeApiResolver.go:141–143` returns the typed result of
`SCQueryService.ExecuteQuery` (N `process/smartContract/scQueryService.go:
245–270`). N `facade/nodeFacade.go:486–493,769–779` converts it to
the API output with `ReturnCode: input.ReturnCode.String()`. N
`facade/nodeFacade.go:303–306`, `node/external/nodeApiResolver.go:155–158`,
`process/transactionEvaluator/transactionEvaluator.go:100–111` and
`transactionSimulator.go:152–184,205–224` instead return the simulation
result with the actual cached typed VM output. That field is excluded
from JSON serialization (N `process/transactionEvaluator/data/data.go:
8–12`); the dry-run String() projection is an explicit in-process
comparison, not a separate facade API string field. The native field
type is C `output.go:121–126`; C `returnCodes.go:5–19,37–51` defines
its enum and exact lowercase strings.

Every non-nil expected query output below carries both forms bound to
their respective surfaces; compare the actual facade string and/or
typed resolver field at the named surface, not a Go constant's name
against a string. Nil-address and empty-function rejections have no
VM output and hence no return code. Shard dry-run `Status` and
`FailReason` are simulation result fields, not VM return codes
(N `transactionSimulator.go:152–184`); do not require a VM output for an
ordinary transfer.

## 1. Two native assemblies

Owner 164 requires both profiles. Use separate, fresh offline in-process
assemblies. Selected = N's selected `cmd/node/config` tree without CLI
overrides. CLI = the identical node tree with S's actual default CLI
overrides; use all entries in their production order, not just the VM
version overrides. Use three shards and one eligible validator per shard
(including meta), no waiting validators, round/nonce/epoch zero, round
durations 6000/600 ms and epoch lengths 20/200 rounds, with a fixed local
genesis timestamp as a fixture input for both. These harness parameters
come from S `cmd/chainsimulator/config/config.toml:2–20` and
`cmd/chainsimulator/flags.go:95–145`, not from an executed case.

| Observable | Selected | CLI |
|---|---|---|
| Handlers / IDs | 4: 0, 1, 2, 4294967295 | Same |
| Effective chain ID (not the source TOML's undefined) | chain | chain |
| General start-in-epoch | false | false |
| Hasher / marshalizer | blake2b / gogo protobuf | Same |
| Execution / query Wasm version field at epoch 0 | v1.5 / v1.5 | 1.5 / 1.5 |
| Query VM count | 1 | 1 |
| ESDT activation epoch | 1 | 1 |
| ESDT base issuing cost (atomic units) | 5000000000000000000 | 50000000000000000 |
| CLI system-account setup | not performed | empty-map setup once per execution shard, no meta |
| Post-prelude simulator round | 1 | 1 |

N `node/chainSimulator/configs/configs.go:34–39,78–177,245–258`
implements the local transformations, including chain ID and epoch
bootstrap handling. N `cmd/node/config/config.toml:888–904,981–1006`,
`enableEpochs.toml:61–62`, and `systemSmartContractsConfig.toml:19`
provide the selected fields. S `cmd/chainsimulator/main.go:124–155,218–252`
and `config/overrideConfigsHandler.go:15–28` apply overrides;
`cmd/chainsimulator/config/nodeOverrideDefault.toml:2–12` also disables
process debugging and web antiflooding and changes its limits. No synthetic
hasher, chain ID or feature activation is required. The separate public
configuration oracle for U06-6/U06-7 is not G17.03's runtime oracle.
Highest numeric gas schedule, N `node/chainSimulator/configs/configs.go:
155–158,508–543`, is gasSchedules/gasScheduleV9.toml, SHA-256
817be1f854faf9082f9f254a3596bfb7ee409fae1b5fc82ad2bbbaedd804b230.
S default main and override file digests respectively:
84939e1af4b544a4c6141884b0f7538235e2a8d28b15d856939a8da3bafe7f72 and
4de11baf8a8d264695634be09f5cf9ff9db710f43afb008bb0f4eef6f2647b1f.
The selected node configuration has 39 tracked files; full admission
must bind the tree and actual materialized settings, not these samples alone.

The offline harness uses NoApiInterface (N
`node/chainSimulator/components/api/noApiInterface.go:14`), no listener,
no auto-generation, no config fetch. This is a deliberate boundary:
S CLI itself uses local free REST ports (main.go:192–193) and subsequently
creates the proxy (268–308); do not label the harness a full CLI execution.

N `node/chainSimulator/chainSimulator.go:95–145,150–169` constructs native
handlers before returning; `components/stateComponents.go:39–80` invokes
the managed native state factory, `components/processComponents.go:235–267`
the managed process factory, and `components/nodeFacade.go:42–72`
the actual API-resolver factory with the assembled holders. Each handler
must have its corresponding shard coordinator, state, process/evaluator,
data/blockchain, core/hasher, facade/query resolver present. Merely loading
configuration does not satisfy the native assembly case.

Negative constructor control, each profile separately: designate a
nonexistent original config directory (fresh local temp destination).
N `testscommon/realConfigsHandling.go:17–25` runs cp -r and returns its
error; `node/chainSimulator/configs/configs.go:79–82` and
`chainSimulator.go:115–118,123–145` propagate it. With the admitted Linux
cp tool the expected constructor return is nil instance and
*exec.ExitError, exit code 1, error string "exit status 1". No usable
instance is returned; this does not assert cleanup of all temporary files.

## 2. Prelude and checkpoints

Before the first block, run the ordinary shard dry run described below.
There may be a genesis trie but no last-executed header: N
`state/blockInfoProviders/currentBlockInfo.go:29–46` supplies an empty
root; `state/accountsDBApi.go:37–54,106–114` refuses the load with
`state.ErrNilRootHash` wrapped as
"nil root hash in accountsDBApi.recreateTrieIfNecessary"
(`state/errors.go:119`). The evaluator's genesis-header fallback
(`process/transactionEvaluator/transactionEvaluator.go:278–284`) does
not establish an API root. Failure is in the simulation result, not a
top-level Go error (transactionSimulator.go:126–184). Live roots,
journals, accounts and header state must remain as at the entry checkpoint.

For CLI, **before GenerateBlocks(1)**, reproduce S
`cmd/chainsimulator/main.go:255–266`: call each of handlers 0,1,2 to set
an empty key/value map for core.SystemAccountAddress; require nil error
for each. N `node/chainSimulator/components/testOnlyProcessingNode.go:
474–513,695–707` loads the account from the **live user adapter**,
iterates zero keys, saves the account and commits. Expect account existence
and a cleared journal in each such shard; no such write on the metachain.
This is legitimate setup, not an unchanged-state assertion. The selected
profile does not make these three calls. Do not assume their roots match
between profiles (or that inserting an already existing account changes
a root). An empty map is not a skipped SaveAccount/Commit.

For both, generate one block: N `node/chainSimulator/chainSimulator.go:
328–339,504–507` increments each handler's round once and creates blocks.
Expect round 1, epoch 0 and a nonempty current executed root in every
handler; establish that before evaluating the post-prelude checks.
Retain the actual committed header identity and root for each. Wait for
the resolver's query readiness signal (zero-delay goroutine,
components/nodeFacade.go:42–47); no arbitrary assumption of readiness
from construction alone.

Establish a checkpoint immediately before every isolated action/batch,
after all permitted state setup and block generation. Observe each of the
eight live adapters (user + peer on each handler) independently: copied
root bytes and journal length, plus independently read sender/receiver
balances/nonces, the selected peer account and staking record where
relevant, and current block identity. Compare with the same adapter
afterward. No intervening blocks or concurrent live state production.
These are equality relations within a profile, not cross-profile root
hash constants (keys are generated; N configs.go:310–380,406–429).

## 3. Shard transaction evaluator

**Wiring.** N `factory/processing/txSimulatorProcessComponents.go:
34–46,62–65,85–115` wraps AccountsAdapterAPI on every handler and
passes the same wrapper to the native processor/evaluator. Shards have
no simulation peer wrapper. The state factory's live user AccountsDB
is distinct from its API AccountsDB (`factory/state/stateComponents.go:
290–315,317–354`; `state/factory/accountsAdapterAPICreator.go:32–48`).
The latter tracks the chain's current executed root. It may share trie
storage with live state; it is not the live mutable AccountsDB.
`state/accountsDBApi.go:57–76,89–144,156–191` recreates its own trie
view on reads and refuses SaveAccount, RemoveAccount, Commit and
RevertToSnapshot. Its JournalLen is always zero, so it cannot be used
as the live journal observation.

The wrapper reads the API store on cache miss; stores loaded/changed
accounts only in its local map. SaveAccount caches, RemoveAccount,
Commit and RevertToSnapshot do not forward (`process/transactionEvaluator/
simulationAccountsDB.go:61–145,217–230`). The evaluator serializes a call
and cleans both wrappers that are present in its defer
(`transactionEvaluator.go:100–110,171–176`).

**Ordinary action.** In each shard use its funded genesis balance wallet
and a distinct ordinary receiver in that same shard. Value 1 atomic unit,
empty data, valid ordinary version, gas price 1000000000, gas limit 50000
(N `cmd/node/config/economics.toml:55–63`). The minimum and chosen
transaction GasLimit are exactly 50000: native ComputeGasLimitInEpoch
adds 1500 per byte to MinGasLimit=50000, with no guarded/relayed surcharge
for this ordinary transaction and zero data bytes (N
`process/economics/economicsData.go:503–519,633–640`). Use the same limit
for the pre-root, nonce-negative, repeat and concurrent dry runs;
sender nonce = independently
read committed nonce n, balance sufficient for value and fee. The genesis
balance wallet is generated per shard (configs.go:339–368).
N `process/transaction/baseProcess.go:35–94,132–151` loads sender and
receiver and validates nonce; `shardProcess.go:227–267,510–597` computes
fee, increases the temporary sender nonce, subtracts value, adds value
to receiver, and saves through the wrapper. Expected in both profiles:
nil Go error, Success, empty FailReason; repeat on the same committed
base succeeds. Two concurrent independent copies on the same evaluator
both succeed, with no state production between them (serialized lock).
A nonce n+1 must yield Fail, nil Go error, exact
"higher nonce in transaction" (baseProcess.go:143–144, process/errors.go:53).
If n>0, n-1 yields "lower nonce in transaction" (146–147, errors.go:56);
at genesis nonce zero this negative is inapplicable, not a uint64
underflow case. Each failure is followed by a successful fresh dry run.

The unchanged sender nonce/balance, receiver balance and shard user
root/journal verify isolation of the live processing adapter from the
hypothetical transfer. Repeat success tests cache cleanup: the next
execution sees n, not the previous simulated n+1. Success itself is
necessary because the underlying API adapter refuses write operations.
A successful account-state query for each shard is its assembled facade
GetAccount, with the genesis balance wallet address and default current
options. Expect nil error, the same nonce n and exact decimal balance b
from the committed checkpoint, and the current shard block identity.
N node/chainSimulator/chainSimulator.go:941–945, facade/nodeFacade.go:
386–402, node/node.go:986–993,1036ff and state/accountsRepository.go:46
select the current account repository. This is an account query, not an
SC query or proof of shard Wasm execution.
Other shard and peer root/journal equality confirms no unintended
cross-handler effects; it is not evidence that a peer mutator ran.

## 4. Metachain evaluator and live peer wrapper

The meta evaluator's user adapter is the same kind of current API wrapper
as above, but its **peer** adapter is a simulationAccountsDB wrapping
the actual live PeerAccounts (`factory/processing/txSimulatorProcessComponents.go:
40–45,90–115,154–169,204–243`). The peer DB is constructed over
PeerAccountsUnit, via `factory/state/stateComponents.go:361–401`.
The meta VM receives the wrapped peer DB as ValidatorAccountsDB
(`factory/processing/blockProcessorCreator.go:1601–1605,1635–1654`).
Thus the wrapper, not a separate read-only API database, is the
non-forwarding boundary for the validator store.

**Observable native action in both profiles.** Select the eligible
genesis metachain validator's BLS public key K from generated nodesSetup,
not from an observed query. Use an ordinary zero-value staking System SC
dry run of getBLSKeyStatus on the meta evaluator with K as its argument,
using a valid ordinary (unguarded, non-relayed) sender on an execution shard.
The native staking Get cost is **5000000** VM gas: N
`vm/systemSmartContracts/staking.go:896–917,919–945` charges it once via
UseGas; N `cmd/node/config/gasSchedules/gasScheduleV9.toml:30–35`
sets Get=5000000; N `vm/systemSmartContracts/eei.go:732–739` permits
exactly that amount. For an ordinary transaction (not an SCR) the
transaction GasLimit is larger: N `process/smartContract/vmInput.go:
37–71,73–97,115–130` and `processorV2/vmInputV2.go:36–73,75–104`
subtract ComputeGasLimit for a sender outside meta. With no gas locked
for the ordinary direct call, the minimum VM GasProvided of 5000000
requires transaction GasLimit = 5000000 + 50000 + 1500*len(tx.Data)
(N `process/economics/economicsData.go:503–519,633–640`;
`cmd/node/config/economics.toml:55–63`).
For the 96-byte BLS key (N `cmd/node/config/config.toml:883–886`,
`node/chainSimulator/configs/configs.go:388,406–425`), native call
encoding is `getBLSKeyStatus@hex(K)`, 15+1+192=208 bytes
(C `parsers/callArgsParser.go:13–35,61–73`, `parsers/tokenize.go:18–25`).
Thus the minimum and chosen transaction GasLimit are **5362000**;
GasProvided to the VM is **5000000**. The limit is below the epoch-0
native maximum (N `cmd/node/config/economics.toml:56`). The meta evaluator models
the destination, not source-shard charging (N
`process/transaction/baseProcess.go:35–94,140–142`,
`metaProcess.go:145–195,220–236` processSCInvoking).
The staking record is registered at genesis (N
`genesis/process/metaGenesisBlockCreator.go:755–805`, including a
required successful isStaked check); the fixture has no waiting, jailed
or unstaked validator. `vm/systemSmartContracts/staking.go:919–945`
reads the staking record from the user snapshot, then calls CanUnJail;
`eei.go:934–945` reads K from the wrapped live validator DB. Require
the actual peer read as part of the composition observation: K exists
and its current list is eligible (process/peer/process.go:241–272). Do not
rely simply on
the returned string (a missing peer can otherwise also yield false).
Expected: nil Go error, Success, empty FailReason, successful VM output
with native `vmcommon.Ok` (0), `ReturnCode.String() == "ok"` on the
in-process dry-run VMOutput, and one ReturnData element, UTF-8 "staked".
Repeat with the same base and gas.
N `transactionSimulator.go:152–184,205–219` supplies status and VM
output; `vm/process/systemVM.go:137–170` supplies the native result.

The unchanged meta peer root, journal and K record confirm that the
actual peer consumer reads without altering the live validator state.
Meta user root, journal and staking record confirm the user snapshot
boundary; distant shard equality confirms no cross-handler changes.
A successful read by itself does **not** exercise peer SaveAccount,
RemoveAccount, Commit or RevertToSnapshot.

### Non-forwarding assertions at composition

The independently required store contract is:
SaveAccount and RemoveAccount return nil, Commit returns (nil,nil),
RevertToSnapshot returns nil; none forwards a database mutation.
N simulationAccountsDB.go:106–145 defines the returns. SaveAccount
may update only the wrapper's cached item; cleanup discards it. The
production peer store has real mutating methods (N state/accountsDB.go:
404,1044,1304–1335,1389–1396). In the separate case implementation,
observation must distinguish live store invariants from wrapper cache
invariants, with the actual native factory-created instance/consumer,
not a substitute wrapper built by the test. For each method, evidence
must demonstrate invocation and non-forwarding (or report it not
exercised); a mere unchanged clean store cannot establish sensitivity.

| Operation | Required observation / meaning |
|---|---|
| SaveAccount | Live account bytes, root, journal unchanged; wrapper's successful return and transient cache distinguish local update from persistent write. |
| RemoveAccount | Previously existing live account remains present with same bytes/root/journal; non-forwarding, not absence before the call. |
| Commit | Nil returned root and unchanged live root/journal; an unchanged already committed root alone would not distinguish forwarding. |
| RevertToSnapshot | Unchanged live journal and root; a clean zero journal alone cannot establish whether rollback was invoked. |

The case reviewer must require evidence of meaningful sensitivity for
these obligations, not infer it from a meta read or shard transfer.
No mutator reachability, sensitivity result or G17.01 credit is claimed
by this source model. If the native exposed action set cannot exercise
an operation, record that limitation explicitly rather than claiming
that an unrelated equality proves it.

## 5. Actual query resolver

N `factory/api/apiResolverFactory.go:299–352,372–397,406–430,473–494`
creates a separate API blockchain and adapter for each query element;
the latter is a new trie over the UserAccountsUnit storer and a new
AccountsDB wrapped in accountsDBApi (583–654). Query resolution uses
that adapter for the hook and built-ins, not the simulation wrapper.
The meta System VM separately receives the state holder's live
PeerAccounts at 529, and its UserAccountsDB is the state's API adapter
when there is no DRWA classifier, otherwise the hook's resolver adapter
(512–530). Do not infer that *all* query reads are via one snapshot:
the live peer dependency is explicit. The selected ordinary staking
storage read uses the hook (N eei.go:167–186,
`process/smartContract/hooks/blockChainHook.go:290–327`).
SCQueryService uses the main chain to resolve the requested committed
header/root, updates the API chain and recreates the query trie at that
root (`process/smartContract/scQueryService.go:199–229,253–270,273–325,
328–374`). The query returns VM output, never applies it to the live
state; VM-local temporary storage/output is distinct from committed
storage (`vm/process/systemVM.go:137–170`).

**Successful state-reading query** in both profiles: call the actual
meta resolver (facade/nodeFacade.go:486–493 -> node/external/nodeApiResolver.go:141)
at committed current meta state, with ScAddress = vm.StakingSCAddress,
FuncName = getRewardAddress, arguments = [K], zero call value as
provided by the query service, SameScState=true. Expected:
nil Go error; facade `ReturnCode == "ok"`, native resolver
`vmcommon.Ok` (0); empty ReturnMessage; exactly one ReturnData
element, UTF-8 lowercase hex encoding of the generated genesis
nodesSetup reward address associated with K (not the BLS key, not
Bech32, not a value obtained from the query under test). Genesis config
maps keys to stake-wallet addresses (N configs.go:406–429);
genesis stake is registered by that address
(metaGenesisBlockCreator.go:776–805). Staking getRewardAddress calls
getStakedDataIfExists and returns hex(RewardAddress)
(staking.go:881–917); stakingSaveLoad.go:46–75 reads and unmarshals
the record via EEI. The query is not satisfied by a fallback constant
or just an Ok return. BlockInfo must identify the selected committed meta
header/hash/nonce/root (scQueryService.go:260–270). A second
getBLSKeyStatus query for K gives facade `"ok"`, native resolver
`vmcommon.Ok` (0), and ["staked"], exercising the
meta resolver's live-peer read in addition to its committed user read.

Exact refusals after readiness in both profiles:

| Input | Observable at facade and underlying resolver |
|---|---|
| nil ScAddress with valid nonempty function | nil VM output, Go error process.ErrNilScAddress = "nil SC address" |
| valid address with empty FuncName | nil VM output, Go error process.ErrEmptyFunctionName = "empty function name" |
| staking getRewardAddress with zero arguments | nil Go error, facade `"user error"`, resolver `vmcommon.UserError` (4), "number of arguments must be equal to 1" |
| staking getRewardAddress with a BLS key known absent from the genesis registry | nil Go error, facade `"user error"`, resolver `vmcommon.UserError` (4), "blsKey not registered in staking sc" |
| ESDT getTokenProperties (zero args or genuinely absent identifier), epoch 0 | nil Go error, facade `"user error"`, resolver `vmcommon.UserError` (4), "ESDT SC disabled" |
| ESDT getTokenProperties, zero args after native activation at epoch >=1 | nil Go error, facade `"user error"`, resolver `vmcommon.UserError` (4), "invalid number of arguments" |
| ESDT getTokenProperties, one genuinely absent identifier after activation | nil Go error, facade `"user error"`, resolver `vmcommon.UserError` (4), "no ticker with given name" |

N scQueryService.go:163–179 and process/errors.go:403–406, staking.go:
881–917, esdt.go:168–170,214–215,1369–1388,2654–2662,
vm/errors.go:197,209. Do not artificially enable ESDT at epoch zero.
If checking the active-epoch branches, advance the local native chain
under each unchanged configuration, establish activation and a new
checkpoint, and then assert the active-epoch results separately.
The disabled result cannot certify the argument/token checks. Choose
the unregistered key and absent identifier from the declared unregistered
fixture domain, not an arbitrary storage error.

**Native query gas (both profiles).** The supplied VM gas is not the
minimum branch cost. N `cmd/node/config/config.toml:1002–1006` configures
MetaMaxGasPerVmQuery=0, unchanged by S
`cmd/chainsimulator/config/nodeOverrideDefault.toml:2–12`.
N `factory/api/apiResolverFactory.go:444–451,473–494` passes that value
to the service; N `process/smartContract/scQueryService.go:34–35,91–103,
591–607` uses its finite default **300000000000** as GasProvided
for every admitted meta VM query. Do not override this budget to test
the thresholds. The following minimum VM gas amounts are source-derived
costs to reach the expected branches, not measured gas remaining.

| Query | Minimum VM GasProvided | Native cost source |
|---|---:|---|
| getRewardAddress(K), getBLSKeyStatus(K) | 5000000 each | N staking.go:881–945; V9 gas schedule:30–35, Get; eei.go:732–739 |
| getRewardAddress with zero args or absent BLS key | 5000000 each | N staking.go:896–917 charges Get **before** checking argument count and registry; V9:30–35 |
| getTokenProperties at epoch 0 (both inputs) | 0 each | N esdt.go:158–170 refuses before dispatch and before UseGas |
| getTokenProperties active epoch with zero args | 0 | N esdt.go:1369–1381 refuses before UseGas |
| getTokenProperties active epoch with absent identifier | 50000000 | N esdt.go:1378–1388,2654–2657 charges ESDTOperations before lookup; V9:30–43 |
| nil ScAddress or empty FuncName | Not applicable (no VM entry) | N scQueryService.go:163–179 |
| shard GetAccount | Not applicable (no VM execution) | N facade/nodeFacade.go:386–402; node/node.go:986–993,1036ff; state/accountsRepository.go:46 |

V9 denotes N `cmd/node/config/gasSchedules/gasScheduleV9.toml` (the
selected schedule in §1); staking.go, esdt.go and eei.go are under N
`vm/systemSmartContracts/`. Zero minimum means that the native branch
returns before a UseGas charge, not that this query should receive zero
gas. A nil VM output has no code or VM gas input.

For every successful or negative query, unchanged live user and peer
roots/journals, tracked accounts and chain block identity confirm that
query trie recreation and VM output do not install live changes. Wrong
address/function never enter the VM, so those equality checks verify
early rejection only. Successful return plus block identity establish
snapshot readership; unchanged live roots alone would not show that the
resolver chose the correct committed root. The peer status read does not
prove that resolver peer writes are impossible in all methods.

## 6. Disposition and boundaries

Owner entry 165: normal mode **offline from accepted pins** may be used;
race mode is a known restriction (H-RB00232/H-RB00249), native cause UNKNOWN,
with separate root-cause investigation. No credit for bootstrap/data/native
VM-factory admission under race. Fallback B: require race-mode pass if
the restriction proves insufficient. Concurrent normal-mode expectations
above do not convert this to race qualification.

No claim for real consensus, P2P, persistence, restart, regulated/DRWA
state, production network or full CLI HTTP/proxy execution; those remain
with their qualification owners. Source derivation is not an observed
pass. Claude A must obtain independent review and bind the oracle, the
separate case producer must supply native observations and all applicable
sensitivity evidence, and remaining SP2-14 admission/qualification
obligations remain open. No code or test changes in this return.

## V2 → V3 correction record

- Required: bind all expected VM return codes to their typed native and
  exact string surfaces; distinguish the dry-run String() projection
  from the query facade's API string. No outcome changes.
- Required: specify minimum gas of every dry run and query from native
  costs; retain shard GasLimit 50000; specify metachain transaction
  GasLimit 5362000 including data cost (native VM Get charge 5000000).
- Separate source correction: v2 described the zero meta query
  configuration as default unlimited. The implementation actually
  provides 300000000000 gas (finite), not MaxUint64. This corrects the
  description, not the configuration or any expectation.

Other v2 expectations and boundaries are unchanged. These are
source-derived expectations only, not executed observations.
