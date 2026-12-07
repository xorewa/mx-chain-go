# SP2-17 model inventory — v5 (F5, partial)

**Candidate baseline:** round 19, `4c77026064ddb98ced1bf948cd0dcd088a248a2c`.

**Sources:** DRWA Development and Decision Plan, SHA-256
`09bd4d5928d216a608617473125b8005a5ee648320f6d4a451a6016b4f836076`;
DRWA SP2 Task Tracker, row SP2-17 (L50) and named consumer rows.
Continuation instruction permits the original brief, previous return and
the files they name. The manifest-listed architecture
(`d2f6ea1d4036c32e8778da53f135961de91cf0d8576c930fb0dd76651e1c7831`)
and qualification specification
(`2cbdf029623bcc3e454ec53ecbdd2fb185d6574c1d74f11992365ac596943722`)
were hash-verified. The retained S1 and S3-r2 draft identities referenced in
tracker L50 also reproduce; that identity check is not re-admission or
closure of their input and native reproduction boundaries. Tracker L50 records previously reviewed
S1–S14 models; this inventory neither reproduces nor invalidates that
review.

Plan L434 requires independently specified models before execution; L539
requires per-operation state, balance/supply/gas/authority/outcome,
producer/consumer inventory and reviewed SEC-05 analysis; L543 requires
justified bounds and safety/progress. Plan L556 says the *detailed*
semantic criteria are in qualification specification §13; L584 explicitly
says a summary table does not replace a detailed clause. The Plan's S1–S15
crosswalk (L442–463) is therefore the scope index, not authority to invent
a concrete state, transition, guard, format, parameter or policy.

## Slice inventory

The following are **projections of the named requirements**, not complete
native state machines. States in this table are conceptual evidence/operation
states unless written in code font. "Progress" is conditional on the named
prerequisites being supplied and the lawful operation being available; it
does not assert their availability. Consumers are tracker IDs without the
prefix SP2-. Every slice also supplies SP2-69 and SP2-74 as applicable;
the shared consumers of S1–S14 include SP2-20, 27, 57, 78–80 per tracker.

| Slice / state machine (Plan) | Conceptual states; forward transition and guard | Safety invariant; progress/refusal boundary | Direct consumers |
|---|---|---|---|
| S1 — P04 value settlement and A01/G3/P13 origin/result binding (L434,449,563,572) | Origin identified → funded pending → canonical outcome → source complete; identity, retained resources, origin and canonical finality required for dependent settlement; four-phase continuation retained. | One credit **or** full return; no unfinalized result, timeout or global pending scan is canonical evidence. Pending requires lawful funded continuation or canonical result. Exact phase/outcome and G3 construction need architecture/qualification; SP2-22/23 are AUDIT FAILED — FIX PENDING. | 22,23,24,45,46,79,80 |
| S2 — P06 protected admin and ingress legs (L450,565) | Scoped verified context → protected leg in flight → canonical ACK → completion; context/purpose/domain and canonical ACK required; redrive of same leg. | A noncanonical ACK cannot complete; restart preserves leg identity; progress requires funded delivery/verified ACK. Exact action and ACK generation semantics depend on 22,23,26,27,78,79. | 27,31,32,33,36,37,38,51,78,79 |
| S3 — P21 distributed metadata acceptance (L437,451,580) | Before feasibility evidence → experiment → supported evidence or explicit unresolved support; authoritative post-distribution copy/propagation contract before capability commitment. | No promise before feasibility; failed evidence requires resolution, not automatic success. Exact allowed operation/copy rules and authoritative readers need qualification §13 and 40. | 38,40,51,67 |
| S4 — P03/P18 holder/recipient currentness (L452,562,577) | Local current snapshot → authorized writer or recipient decision → CAS/rollback completion; local destination currentness, invocation route, canonical result, F07. | A refusal or failed write must not become a committed effect; no nonlocal-current substitute. Progress is subject to local availability, canonical evidence and pressure bounds, not timeout. Exact authority and state versions depend on 22,23,26,41,42,43. | 41,42,43,44,46 |
| S5 — P01/P02 bootstrap and P08 setup (L435–436,453,560–561,567) | Registration and activation are separate scoped positives; genesis closure plan equals the consumed intent plan (Plan L377, L383, L387), mismatch leaves registration and genesis untouched; earliest classification/protected storage before native effect; materialize exact native type/protected manager; setup → ready ACK → `SETUP_SEALED` → `OPEN` with complete relevant seal evidence. | Zero ordinary window, monotonic seal, lagging shard cannot substitute complete readiness, no reopening setup. Progress after valid registration/activation and setup evidence; wait/refusal if prerequisites unavailable. Exact registration/activation, K.13 set, joint epoch/round, F09 and resource/authority rules need 11,24,26,27,29–38. A partial actual-writer projection is linked below. | 25,29–38,39,40,70 |
| S6 — P17/P20 classification and storage isolation (L435,454,576,579) | Route not admitted → classified and protected before relevant effect → committed or rolled back; fresh storage/recovery and route inventory. | No unclassified native effect, preserve ordinary look-alike keys and ordinary flow. Progress requires admitted route, viable state and real protections; an unknown route refuses. Complete route and storage schema depend on 20,21,25,68. | 20,21,25,68 |
| S7 — P05/P19 supply and family policy (L438,455,564,578) | Origin/family initialized → capped issuance/nonce accounting → permitted decrease class with co-committed position where required. | Origin-only issuance, cap/creator/number continuity, one identifier-wide CEB, no unpaid-claim burn, disjoint supply classification. Progress depends on funded and legally available writers; exact policies, caps, decrease and C-N3 criteria need 35,36,48,49,78. | 35,36,48,49,64 |
| S8 — P15/P19 ordered mixed value batches (L456,574,578) | Input ordered batch → destination recipient decisions/native execution → all credit or one full authenticated return. | All-or-nothing; exact nonce/quantity, native EGLD and ordinary/regulatory outcomes; ordinary equivalence. Pending settles only with canonical outcome. Exact carrier/processor and D12 supported scope need 18,43,46,47,49,50. | 18,43,46,47,49,50 |
| S9 — P06/P21 protected role and metadata lifecycle (L457,565,580) | Role/metadata operation requested → allowed-state scoped check → canonical effect/ACK or refusal. | Closed-state denial and authoritative metadata/creator contract; progress only on supported capability and state. Exact WIND_DOWN operation matrix and copy ownership need 32,36,40,51. | 32,36,40,51 |
| S10 — P07/P08 requalification (L439,458,566–567) | Closure → drain → prepare → currentize → provision → resume; impossible plan refuses; cancellation has durable continuation. | Fixed target, exact ACK generation, pending ownership and funded continuation; no premature resume. Progress requires available lawful fixed-target completion; exact F03/F05/F07/D11/D13/cutoff and repair semantics need 30,32,36,37,41,52. | 30,32,36,37,41,52 |
| S11 — P09/P10 administrative transfers and guardians (L459,568–569; tracker SP2-45) | Arm → valid projection → source debit before expiry or durable non-consumption at expiry → settle. Native account/guardian route separately preserved. | Source t<E debit vs t≥E expiry; no DRWA guardian hook/charge; no timeout substitution. Progress requires canonical outcome or durable expiry/non-consumption, with resources. Exact time, expiry, submitter and purpose rules need 24,27,44–46,53. | 24,27,44–46,53 |
| S12 — P11 programme recovery and technical-root fence/succession (L460,570) | Local dependency availability → recovery/fence/succession actions → refreshed terminal attestation. Keep programmes and technical-root owners separate. | No advancement without required local dependencies; preserve exact authority and fixed targets. Progress requires recovery availability and lawful successor/fence evidence. Exact D03/D15/RecoveryRebindFence semantics need 26,28,52,55,56. | 26,28,55,56 |
| S13 — P12/P13/P14 FAIL_SAFE/emergency (L437,461,571–573) | Persistent emergency head add/broaden/lift and plane fan-out → independent containment → supported repair → exit. | Exact ordering, independent floors, canonical origin, bounded promotion and no repair relying on the defect itself (L512). Progress requires a supported lawful repair/exit; no claim of support before evidence. Exact D04/D08/D09/D10 and three interpretations need 54,57–60,71; 58 and 60 NOT STARTED. | 22,54,57–60,71 |
| S14 — P16 terminal profiles (L462,575) | Wind-down → lawful completion of terminal plan, D4 writer where needed → paid/approved full-claim burn → same-generation terminal attestation/seal. | Exact D06 waiver; no onward sink use; paid-before-burn, position conservation; funded completion. Progress requires available lawful writer/authority and plan; terminal seal only with same generation. Exact profiles and D05/D06/D19 criteria need 48,49,52,57,58,61; 61 NOT STARTED. | 37,48,49,52,57,58,61–64 |
| S15 — Gate Q evidence composition (L440,463,546,556,584; tracker L50/111) | Outstanding evidence/dispositions → complete reconciled P01–P21/cumulative obligations → cold review → owner freeze. | No automatic propagation of prototype credit; no freeze before all required evidence/due decisions. Progress requires the missing prerequisites; rejection/escalation or owner decision remains explicit. Tracker L50 says S15 is done just before SP2-74; SP2-74,75,76 NOT STARTED. | 74,75,76 |

## Executable inventory and oracle links

| Version / linked source | Independent bound and actual production comparison | Limit and remaining binding |
|---|---|---|
| S1/P04 source-completion v1, `process/drwa/qual_sp217_completion_model_test.go:16` | Architecture L10558–10563 and L6881. Two reachable phases × three actions × five fixture route labels × two canonical outcomes = 60 edges. Actual `valueEffectCompletion.go:65`, carrier funding and open-effect accumulator native stores; checks retained price, count, phase, exact result and unchanged root/journal on work-unavailable/restart/idempotent replay. After a pending edge, restoration and same evidence allow one completion; terminal needs no work. | Canonical result, route, funding, verifier and application sentinel are fixtures. Does not prove independent native debit/credit/return/finality, gas-refund beneficiary or wire admission. |
| S2/P06 readiness ACK set v1, `process/drwa/qual_sp217_admin_ack_model_test.go:19` | Architecture L3312–3316/L4426–4438. Two readiness admin effects × three required execution-shard ACKs: all 64 mask states, all 192 forward edges; complete-set-only effect closure, accumulator count, retained carrier phase and readiness predicate checked against `registrationDrivers.go:112`, `adminEffectOrigin.go:490`, `openEffectAccumulator.go:268`, `burnForAllReadiness.go:312`. Every pending mask has an exhibited continuation of at most six lawful canonical ACKs. | Native body/reader under fixture-admitted authority, binding, prices and intact canonical proof assumptions. Applies to the two readiness effects only; not complete P06 provenance, unavailable proof producers, restart or actual native transport composition. |
| S5/P01 V-1 plan equality v1, `process/drwa/qual_sp217_setup_model_test.go:190` | Both valid intent plans × both proposed genesis plans (Plan L377/L383/L387). Actual registration fixture and activation records writer via `qualActivationFixture.activate` (`qual_drwa_activation_records_test.go:260`); exact intent/association/member/count invariant; mismatch refuses and keeps root/journal and absence of genesis/LRC; matching retry witnesses progress. | Synthetic genesis/authority fixture and the valid-plan pair only; does not cover all K.13 cases, native ingress, cancellation race, or activation after restart. |
| S5/P08 ordering v1, `process/drwa/qual_sp217_setup_model_test.go`, `sp217SetupExpected:29`, `TestQualSP217SetupOrderingModelV1:61` | Two initial readiness partitions; reachable SETUP, SETUP_SEALED and OPEN under completed prerequisites. All four action/authority combinations per state; graph depth two; each transition uses `setupLifecycle.go:106` (`advanceOwned`) through `qualSetupLifecycleFixture.advance`, checking admitted/refused outcome and LRC plus root/journal unchanged on refusal. | Host-provided authority, readiness, seal/quiescence, supply and other premises are synthetic. Pending ACK partition explicitly waits/refuses within this projection; no claim of complete protocol liveness, registration/activation, or cross-shard native evidence. |
| S5/P08 readiness v1, `process/drwa/qual_sp217_setup_model_test.go:144` | All 8 subsets of 3 execution-shard readiness ACKs; actual `convergenceRecords.complete` (`convergenceRecords.go:549`) and `setupLifecycle.advanceOwned` (`setupLifecycle.go:106`); proper subsets refuse with unchanged root/journal, complete set seals. Bounded progress witness per subset: supply missing ACKs, complete, seal (≤5 steps). | Real canonical reader and lifecycle writer; readiness-producer/authority hosts remain the SP2-37 fixtures. Does not admit those production providers or cover the actual OPEN effect path. |
| Existing D01/D02 matrix, baseline `process/drwa/qual_sp227_matrix_model_test.go:679` | Full enumerated 25×9×9×2×2×2×6×5×3×2 combinations against `scopedAuthorityPlan` with exact expected proof/binding roles; single-premise variations separately. | Selector product, not reachable state-machine/liveness proof. Healthy other premises and selected faults do not enumerate full histories. No new credit. |
| Existing D03 accounting, baseline `process/drwa/qual_sp228_bounded_model_test.go:42` | Five pairs of synthetic capacities, all legal abstract snapshots and each individual deletion, compare aggregate/members and persisted counts; separate benign expiry case. | Snapshot/deletion accounting, not exhaustive admission or nested recovery transitions; no liveness claim. No new credit. |
| S5/P08 seal propagation v2, `process/drwa/qual_sp217_setup_model_test.go:253` | Architecture L2489–2503; qualification P08, SEC-05 (Architecture L6881). Independent three-bit seal and OPEN sets, all 36 pairs of delivery permutations, all prefixes. Actual convergence completion (`convergenceRecords.go:549`), seal origin/receipt (`lifecycleSealOrigin.go:273/328`), lifecycle transition (`setupLifecycle.go:106`) and shard seal processing (`lifecycleSeal.go:435`). Checks every shard lifecycle and metachain lifecycle after each delivery; compares incomplete seal refusals and unchanged root/journal. Every modeled prefix exhibits bounded progress along its remaining deliveries. | Other OPEN predicates and quiescence are satisfied by fixture before the modeled graph; no proof of actual metachain quiescence/current supply/authority/configuration producers, arbitrary message schedules or full native OPEN admission. Bound from metachain SETUP_SEALED: at most 3 seal deliveries (with outcome + ACK), 1 phase completion, 1 OPEN transition, 1 OPEN dispatch and 3 OPEN deliveries. |
| S5/P01 registration retry v2, `process/drwa/qual_sp217_setup_model_test.go:339` | Architecture L2507–2509, qualification P01. Seven token families × two closure plans, all four edges of OPEN/CONSUMED under available/unavailable native creation (56 model transitions). Actual authenticated registration admission (`registrationAdmission.go:91/238`), native record store and original rollback boundary. Checks intent, membership, registry count after consumption, BootstrapDeny and root/journal preservation on refusal; one committed output. Every OPEN refusal has an exhibited one-step successful retry. | Synthetic creator, authority and admission proof sources; no claim of native System-SC creation, cancellation, cross-shard ingress or all K.13 cases. |
| S3/P21 local construction v1, `process/drwa/qual_sp217_metadata_model_test.go`, `TestQualSP217MetadataLocalConstructionModelV1:54` | Architecture L3183–3188; qualification L329. Conditional DynamicNFT attribute replacement, three reachable public-construction states, two replacement actions and two synthetic schema verdicts: 12 edges. Actual local native mutation through `metadataNativeMutation.go:247` (`runMetadataMutation`); compare complete public metadata, nonce, family, quantity, and unchanged native root/journal on schema refusal. From every nonterminal state one lawful replacement reaches the synthetic target if its schema is accepted. | Only a local construction, with the existing synthetic current view, role and schema fixture. No admitted profile, authoritative-version contract, remote-copy consistency or cross-shard capability promise. SP2-40 remains required. |
| S4/P03 pending promotion v1, `process/drwa/qual_sp217_pending_model_test.go`, `TestQualSP217PendingPromotionModelV1:35` | Architecture L5208–5232. Two sequential decisions in five reachable states: eight next-step availability/refusal edges and terminal census. Actual `pendingFinalRecords.go:326/421/121` (`stage/promote/final`) on native stores; verify exact retained final and pending bytes/hash, bounded per-origin item census, and one observation per successful promotion. Commit and recreate the trie after every successful transition. Refusals preserve root and journal. Every unfinished state can complete in at most four lawful steps with prerequisites supplied. | Component owner and canonical verdict are synthetic. Does not qualify the native destination holder writer or its route-specific importer, funding, or P18 recipient admission. |
| S5/P08 local initialization v3, `process/drwa/qual_sp217_initialization_model_test.go`, `TestQualSP217SetupInitializationModelV3:35` | Architecture L2415–2460. Seven native families and both closure plans/origin partitions: 98 initialization/resource edges across complete local required-record sets (including no-work partition). Actual `setupInitialization.go:50` (`initializeOwned`); compare exact zero SupplyState and PositionTrackingState records under the fixture encoding, unchanged SETUP LRC, root/journal preservation on refusals; each unfinished local record set has a one-step conditional progress witness. | Root grammar, resource and current-CEB providers remain synthetic. Local initialization is not canonical readiness, does not emit an ACK, and does not qualify the native setup or OPEN producer. |
| S5/P08 funded completion and OPEN v4, `process/drwa/qual_sp217_setup_completion_model_test.go:38` | Architecture L2415–2420/L2465–2503/L4528–4531. Three execution shards; all eight pre-seal funding masks with all canonical admin ACKs already credited, both current-admin verdicts; all eight quiescence masks behind seal; all eight current OPEN premise masks after complete quiescence. Actual `SetupOperations.Seal/Open` (`setupOperations.go:148/153`), native outcome, canonical receipt, `SetupControlCompletion` and `SetupOrigin.VerifyOpenSupplyState/VerifyOpenPositionTracking` (`setupOrigin.go:180/191`). Exact per-leg funded bitmap/terminal census, readiness/admin ACK and LRC observations; refusal preserves root, journal, LRC and nil output. Each incomplete phase has a conditional continuation with at most three remaining legs and one lifecycle step (plus the actual seal deliveries between phases); OPEN rejects further setup transitions. | Single fixture order of receipt delivery, no arbitrary interleaving/restart claim. Canonical proof, admission, pre-seal fence and current admin/fence/emergency observations are fixture inputs; actual supply and position verifiers run under admitted fixture seal evidence. Does not qualify the native producer of all those premises. |
| S8/P19 first regulated FT transfer v1, `process/drwa/qual_sp217_first_transfer_model_test.go:33` | Architecture L3132/L4511–4514/L5141/L6088/L7426. Three lifecycle labels × all positive amounts 1..13 for a source holding 12 (39 edges, 12 success and 27 rejection). Actual `directHolderRoute.execute` (`directHolderRoute.go:211`) and position/native ESDT join; exact holder balances and position leaves, their sum 12, origin live supply and aggregate positions 20, unchanged supply bytes; rejection leaves root, journal, position record and output count unchanged. Admitted OPEN edges reach their result in one request; lifecycle/insufficient-funds refusal is terminal for the request. | Isolated native component under synthetic signed transaction, admitted policy/prelude and price premises; starting labels are injected, not reached by real registration/setup history. Single same-shard plain fungible transfer, not the production dispatcher, arbitrary batch, cross-shard receipt or full admission matrix. No implied ability to transfer before setup completes. |

S1–S5 and S8 have the executable projections above; no full slice is
claimed. SP2-14 public configuration expected data and G17.03 isolation
model are separately bound in `docs/drwa/sp214/DERIVATION.md`; they do not
qualify S1–S15 or admit simulator execution. No new executable product
oracle is claimed for S6, S7 or S9–S15; the retained owner-boundary and interface
conditions below remain open.
The carried S1–S14 review record in tracker L50 is not enough to recover
the exact independent models, and S15 is not an admitted composition at
this candidate. No row is accepted by this inventory.

## Required owner/coordinator decisions and inputs

1. **Remaining exact inputs**: the continuation names the prior return's
   sources, so the two approved documents were consulted. Plan L539/L556/L584
   and tracker L50 additionally require the full slice-specific first-consumer
   decisions, SP2-16 dispositions, source/configuration admission and
   independent model review. The two reproduced retained draft identities do
   not substitute for those inputs. Do not infer missing predicates or
   expectations from the implementation.
2. **Gate Q timing**: tracker L50 already records owner option A (S15 done
   just before SP2-74) and S6–S14 task-defined boundaries to be raised with
   owner before modelling. No alternate timing assumed. Reconcile the underlying records and first-consumer values and obtain the
   explicit slice boundary before assigning concrete new bounds.
3. **Prior first-consumer corrections**: retain all four SP2-15 audit-10
   findings in tracker L50, especially C-N3 closure and the source-guard
   omissions. Do not substitute values derived from non-governing items or
   erase closure-gate conditions. No resolution is inferred from the
   catalogue status.

## Outstanding exact model-to-consumer bindings

These are missing **qualification bindings** for the full slice, not claims
that a named production function does not exist. Plan L539/L556/L584 and
Architecture L6881 require concrete per-operation expectations independently
of the implementation, with admitted sources, and separate progress checks.
The SP2-17 tracker requires the SP2-16 dispositions, first-consumer recheck
and prior audit findings as input to each slice. Those obligations remain
open beyond the projections listed above.

| Slice | Waiting dependency and exact missing model/oracle interface |
|---|---|
| S1 | SP2-22/23 and 45/46, 79/80: admitted canonical result/negative-proof reader identity and typed source debit → destination settlement/return → refund → source-completion accounting relation per carrier. |
| S2 | SP2-27/31/32/78/79: admitted purpose-to-proof roles and protected operation/phase binding, authenticated admin result/ACK and same-leg funded completion interface. |
| S3 | SP2-40: admitted per-family metadata operation/readers and authoritative-version observation contract; S3 r2 retains required-reader/version and first-consumer unknowns; Architecture L3188 requires explicit per-family storage locus, changed-field/Creator census and admitted flags before capability admission. |
| S4 | SP2-22/23/26/41/42/43: admitted destination-local holder decision and current dependency inputs, versioned CAS and canonical finality reader for each supported route. |
| S5 | SP2-29–38 and 22/23: admitted registration/activation/bootstrap and native setup-control producers, including exact canonical proof/leg completion inputs to SetupControlCompletion. SP2-38/49/54/52/55/56: bind production current readers to `SetupAdminStateVerifier.VerifySetupAdminState`, `SetupOpenFenceVerifier.VerifyNoProhibitedOwnerOrFence`, `SetupEmergencyHead.VerifyTokenRestrictionInactive`, and canonical origin evidence to `SetupOrigin.VerifyOpenSupplyState` / `VerifyOpenPositionTracking`; native lease dispatcher and metachain + all-shard quiescence producers. V1–V4 cover only listed projections. |
| S6 | SP2-20/21/25/68: complete classified native entrypoint inventory and protected-key schema/state recovery contract, with owner boundary and ordinary comparison admitted. |
| S7 | SP2-35/36/48/49/64/78: origin/nonce/supply/position schema and independently bound cap/terminal-decrease authorization plus C-N3 closure condition. |
| S8 | SP2-18/41/42/43/46/47/49/50: production `directHolderRouteHost.NativePrelude/GateGas/VerifyForward` bound to original native dispatcher, current source/destination local holder and recipient decision owners, plus ordered batch carrier/processor and native per-leg outcome, atomic credit/full-return receipt and ordinary-path comparator. First-transfer v1 is conditional on the fixture host. |
| S9 | SP2-32/36/40/51: lifecycle-specific role/metadata operation matrix and authoritative state/ACK readers by nonce family. |
| S10 | SP2-30/32/36/37/41/52: fixed-target prepared-owner/closure/drain/currentization/provision/resume phase inputs and durable cancelled-continuation interface. |
| S11 | SP2-24/27/44/45/46/53: evaluated-header time, exact scoped action and source expiry/non-consumption proof inputs plus native guardian/relayer route admission. |
| S12 | SP2-26/28/55/56: distinct programme recovery and technical-root succession/fence owner interfaces, local dependency and refreshed terminal-attestation inputs. |
| S13 | SP2-54/57/58/59/60/71: supported plane/fan-out, canonical emergency head promotion and repair/exit interface for all three D08 interpretations; 58/60 not started. |
| S14 | SP2-48/49/57/58/61–64: both terminal-profile plan, D4 paid-claim/position writer, complete same-generation terminal evidence and funded seal interface; 61/62/64 not started. |
| S15 | SP2-74: admitted Gate Q composition input (per-prototype evidence, disposition census, cold review and result) and owner boundary; tracker expressly schedules immediately before SP2-74, which is not started. |

Bounds are synthetic test bounds, not selected runtime limits, availability
guarantees or claims of architecture freeze. These are partial components, not SP2-17 completion.

## Layer-rule annex (6 December 2026)

The retained bounds, fixture limitations and independent review scopes above
are unchanged. The assignment of outstanding work is reconciled in
[sp217/LAYER_RECONCILIATION.md](sp217/LAYER_RECONCILIATION.md): abstract expected
models stay with SP2-17; later native producer bindings and prototype campaigns
are carries to their corresponding consumers, not artificial prerequisites.
See the source-scope supplement, exact retained model references and SP2-14
conditional public expected-data preview in the same directory. These are
not newly admitted exact native or simulator outcomes.
