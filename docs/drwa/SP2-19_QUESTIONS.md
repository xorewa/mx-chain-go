# SP2-19 — effective W01 graph and E05 readback

Published source base e82a262f16. Fresh offline module discovery yields 464 unique modules and 4,640 unique edges; compared with the retained 43836c4bca W01 receipt, no edge additions/removals and identical go.mod/go.sum. This is the Node graph, not the selected multi-product tuple. Retain Z7's 103-item carry overlay (20 areas plus 83 obligations); no earlier receipt superseded beyond its exact scope.

Area inventory: node (native CLI/main, epoch, round and preferences loaders); builtins (native Common factory); representations (native DTO/public config); VM and native VM (shard/metachain factory, effective version); historical VMs (pinned module replacements and historical selection); infrastructure (native P2P/storage/crypto dependency graph); proxy, API, indexing (actual selected consumer artifacts); Go/TS/Python/Rust SDKs and wallets (external selected source/tool lock and consumers); simulation (selected simulator descendant); deployment (sealed generator/role inputs); platform (selected orchestration and receipt); optional integrations (scope and source lock); delivery (immutable package identity/first-use). The unchanged W01 area/carry overlay supplies prior per-area provenance; fresh Node graph is recorded separately and does not assert missing external producer evidence.

The new native fixture test compares all 21 epoch fields plus the Supernova round in retained E05, and the additional execution-result-order/optimized-store fields to typed native loader output. SaveToSystemAccount and SendAlways use their actual native field bindings rather than invented fields. The effective negative GlobalMintBurn and positive ESDT predicates are checked against the loaded handler. Existing E05 and ordinary path qualification remains unchanged.

## Owner question Q4/Q6

Which immutable selected package, all-role public inputs, synchronized external product/dependency pins and scope are to be qualified against T03/T09 and SP2-01? The selected profile and actual protected first-use evidence cannot be derived from a public qualification fixture or from matching Node locks. The earlier Z7 retained E05 dispositions and unsupported carries remain explicit; do not admit configuration on this graph alone.

## Round 19 reconciliation

F4's two files are already present byte-for-byte at published round 19
`4c77026064ddb98ced1bf948cd0dcd088a248a2c`. Its patch is empty on this
base; no duplicate commit was created. Offline Go 1.26.11 `go list -m all`
and `go mod graph` yield 464 unique modules and 4,640 unique edges
(delta **0/0**), with identical go.mod and go.sum to e82a262f16 and the
accepted node baseline. Full graph and lock receipts are retained separately.

### Accepted product baseline, not a selected all-role delivery

Owner entry 152 (OWNER_DECISIONS_20261201.md:85,90–95) accepts the
SP2-81C four-product baseline within its stated limits; paired equivalence
and final stagecheck remain owed. Later rounds are deltas, not an
acceptance of a different package. The exact source/lock inventory is:

| Product | Full commit | go.mod SHA-256 | go.sum SHA-256 | Node selected |
|---|---|---|---|---|
| Node |  f34a5b076b0f749b46cc1d9036c53f20aa8b6fca | 49ed461feb729c36a8055a1dcc95269bd71f5cecfa8396c95bb13ee00f26e974 | 1591a1e8344e46dc04400b995d2a5be138148dc4e9d121d1fe03684d3c71d6de | self |
| Deploy | 7d57c0e71cc2369d342af5acc70952c107649cbf | 58a566d5c345e85873672267cbfae47d00466e139bc40d64a0d2256b8337859f | f7baa1ec399c005a86aa3a77453e71d0fbaae82fdc3ff80e912aca6f90af0f1a | f34a5b076b, go.mod:170 |
| Proxy | 83287da4cd2c0fc9c92fd9ded4c911ace00099c6 | 2f90c0233745374afc7432bbdd330cf986508ff46ae84a72f061ddc741ccb047 | 8e88508570ffc640c0126aadac1deed79b9629fc0918cfc067097edca53c9038 | no Node Go module dependency; core v1.5.1, go.mod:10 |
| Simulator | ca509706d93a5012d0b247ca7d4baacd044b97a8 | 2644d774723a3afd277d39f310bc9a353dd255ad93e17528a56d68a8d9907c4b | f07faa8220162e90d25cdd8e2f89ad5ec171c55f406595e73cb2aec6e77fafed | f34a5b076b, go.mod:196 |
| Round 18 localnet builder (separate) | 4bd88ebb9d7d4c2c48f0b145665ba87d415cf44b | 1e32e5177fdc8cefb3c830969bd8dc9a780e36ac8602f38956fc52908fe93cec | 56338abd65aa61a4649f4107312979bf57ffb5eacc85b0f5c1fc10379a760987 | e5ddc37e955005869b16429b866a9f6eae457ff9, operator/localnet/package/node-pin.json:4 |

### Round 18 actual-file native readback

Five distinct retained synthetic localnet package candidates select the
same round-18 node, but have distinct immutable package identities
(native_package_identity.sha256 in each manifest). The supplied builder
commit alone did not identify the selected delivery/run. On 2 December the
coordinator confirmed **f318e** as the selected round-18 delivery. Its
manifest SHA-256 is
`e2a55a4136e87e6792ec006ce33d6dd826750f87edc558501bfdc2876d6a1e6e`.

| Retained candidate | Package identity SHA-256 |
|---|---|
| f318a | 30144d07f0bdb8533b241fd64acb35d0e29e03da58e48b842a590ddaa30f6ecb |
| f318b | 8c0ed43113fdeef686718d2b93822e7f998c702432b8c7891f619ee019b381a9 |
| f318c | c45693a2350f27c59efa0dba47bafca2cdda759ee00ce73f179b4151df919cee |
| f318d | d42f8da207ee69dc67b72be6262d17add0025afd003ebab92c32ca3d76507fc8 |
| **f318e (selected)** | 5da5962420e7a6ef505edc3402e03a751d19d32b6478bc3de393ee1df666c07b |

All five share byte-identical epoch, round, economics, ratings, and DRWA
overlay files. Within each package the validator and observer main configs
are byte-identical. Across packages those main files differ. Retain only
the seven exact native loader inputs per package outside Git (the main
configs include private local paths); no key files or programme material
are included. Test `TestQualF2SP219Round18PackageE05` requires
`-tags=drwa_sp219_package` and DRWA_SP219_PACKAGE_DIR pointing to the
retained input root; it fails on absent or hash-mismatched inputs. It
checks both role files in all five candidates with the actual native
loader and native predicates, not a recreated TOML or synthetic overlay.
Both selected f318e role cases passed; the other four candidates are
comparative readback only.

E05 field differences from the earlier public fixture, measured by native
readback: FixDataTrieLeafValidationEnableEpoch 0→1;
FixCorrectSmallIntAndGasLimitsEnableEpoch, OutputRollbackOnDestContextEnableEpoch,
KeepReturnDataOnAsyncTransferCallbackEnableEpoch each 0→2;
SupernovaEnableRound 440→40; enforcement epoch 3→2.
The other 19 E05 epoch fields match. At enforcement, GlobalMintBurn is
false, ESDT is true, SaveToSystemAccount and SendAlways are both active
from epoch 1, and the joint epoch/round boundary is 2/40. This does not
admit delivery, protected first-use material, or runtime/CLI overrides.

### W01 twenty-area disposition (source-bound baseline scope only)

“Covered” means source/dependency identification in the accepted baseline
tuple, not fresh runtime credit or stage acceptance. The 103-item Z7 carry
overlay remains unchanged, including all 83 obligations.

| Area | Disposition and boundary / missing producer and row |
|---|---|
| node | Covered source: accepted f34 node; round 19 graph delta above; native loaders common/configParser.go:24,128. Runtime admission and paired equivalence remain SP2-81C. |
| builtins | Covered dependency: accepted node go.mod:26,203 VM-common v1.7.3 replaced by f15e7a9fce70. Consumer/unchanged-flow proof stays with its existing rows. |
| representations | Covered dependency: node go.mod:20, core v1.5.1; actual node native config loader above. External representation/consumer proof SP2-65. |
| vm | Covered dependency: node go.mod:27 VM v1.5.52. |
| native_vm | Covered factory source: process/factory/shard/vmContainerFactory.go:70, process/factory/metachain/vmContainerFactory.go:76; native bridge race restriction remains SP2-14/SP2-81C. |
| historical_vms | Covered pins: node go.mod:28–30 v1.2.70/v1.3.71/v1.4.100; historical admission carries unchanged. |
| infrastructure | Covered pins: node go.mod:19,21,25 communication, crypto, storage. Actual role/node network and persistence evidence remains SP2-13/SP2-81C. |
| proxy | Covered selected proxy source 83287da4cd and lock, above. End-to-end producer SP2-65 remains owed. |
| api | Node and proxy source in accepted tuple; missing actual selected API observation producer and end-to-end proof, SP2-65 then SP2-66. |
| indexing | Node go.mod:22 pins es-indexer v1.10.3; missing selected indexer artifact/consumer evidence, SP2-65/66. |
| go_sdk | Missing selected Go SDK lock, tool admission and independent consumer fixture, SP2-12/65. |
| ts_sdk | Missing selected TypeScript SDK lock, tool admission and independent consumer fixture, SP2-12/65. |
| python_sdk | Missing selected Python SDK lock, tool admission and independent consumer fixture, SP2-12/65. |
| rust_sdk | Missing selected Rust SDK lock, tool admission and independent consumer fixture, SP2-12/65. |
| wallets | Missing owner-selected wallet scope and artifact/observation producer, SP2-01/65. |
| simulation | Covered selected simulator source ca509706d9 and node/VM lock above; G17.03 admission limits and remaining SP2-14 qualification unchanged. |
| deployment | Covered selected deploy source 7d57c0e71c and node lock above; round-18 loader readback is separate. Selected package f318e confirmed; missing complete all-role startup/protected input receipt, SP2-13. |
| platform | Missing owner-selected RWAPlatform source/tool lock and orchestration/consumer receipt in this baseline selection; W12/W14 (SP2-65/66 consumer scope; SP2-01 owner scope). |
| optional_integrations | Missing owner-approved optional integration inventory (selected or source-backed unsupported), SP2-01; selected tool/consumer evidence SP2-12/65 if applicable. |
| delivery | Selected round-18 immutable package f318e confirmed; missing complete all-role delivery and protected first-use receipt, plus paired stagecheck; SP2-13/81C and W14 final release. |

### Q4/Q6 disposition

Entry 152 resolves the four-product **baseline tuple** portion of Q4/Q6.
The coordinator subsequently confirmed f318e as the selected round-18
delivery and confirmed that entry 152 covers only the four-product
baseline, with external producer scope left open. The native E05 file
readback of both selected node roles is complete.

Q4/Q6 remain partially open for external SDK/wallet/platform/optional
producer scope and all-role protected first-use material. Entry 152
lines 90–95 expressly preserve the baseline's limits and pending
stagecheck; the builder's node-pin.json line 4 selects a different node
than the accepted baseline. No broader inference or superseding carry
is justified. The remaining producer/row gaps are listed above.
