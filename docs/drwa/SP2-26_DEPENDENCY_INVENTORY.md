# SP2-26 — P11 local dependency and current authority-bundle inventory

Construction inventory, not a release format, qualification approval or
completion of P11. Basis: Plan L570; Architecture v4.2.8 L6317–6322,
§4.1, §4.9 and E.16/E.17. Source: published round 18
`e5ddc37e955005869b16429b866a9f6eae457ff9`, plus SP2-23
`4242e5f24dfa1951a8326d2c75c1cff46d9497e2`. Coverage here is the
source-visible consumers and applicable architecture obligations, not proof
of consumer routes that are not implemented.

## Common local CEB contract

For a current token CEB, all positive consumers require one exact local
canonical token/epoch/body hash. The local system account supplies the
protected pointer `DRWA@currentCEB@ + F(token)` (epoch, hash), the immutable
body `DRWA@CEB@ + F(token,U64(epoch))`, and every immutable referenced
material `DRWA@dependency@ + F(kind,id,version)`. Here F is native Batch
framing; H is the configured record hasher. No cross-shard read or remote
fallback supplies local authority. The appropriate native record owner,
not a caller's certificate or request fields, installs these items.

The round-18 CEB decoder enumerates the authority sets by purpose
(`cebAuthority.reference`, exact set ID/version/hash), the mandatory
manifest/profile reference, and all other declared dependency references
(e.g. the gas/profile, schema, parser and token-administration materials
required by the selected interpretation). It also binds all opaque CEB
policy fields in the exact CEB body. `decodeCEB` recomputes the authority
bundle commitment and validates canonical framing. The authority bundle
hash is **not** the complete dependency hash. The latter is independently
defined as H(F(tag, sorted F(kind,id,version,hash) entries)) with the
existing LocalDependencyCommitmentTag; the sort key is F(kind,id,version)
and repeats reject. No producer may supply a subset or substitute the
authority-only commitment. The admitted CEB format and the dependency
references are experimental. Actual completeness/meaning of profile,
schema, policy and authority materials and canonical import provenance
remain their owners' responsibilities; the default CEB decoder verifies
their referenced bytes, not their entire inner interpretation or the
canonical route that installed them.

`currentLocalDependencies.resolve` checks the exact local pointer/body,
bounded reference list, every material and hash and the owning decoder.
`revalidate` resolves again and compares the exact keys/bytes. The native
root/journal stamp avoids duplicate unchanged-key reads; there is no
reusable privilege or cross-block permission. `LocalDependencyGate.VerifyCurrent`
also checks the authenticated expected complete dependency commitment;
`VerifyCurrentEpoch` derives the exact CEB and dependency hashes for a
consumer that has an authenticated epoch. Both deny absent/unreadable,
wrong-version, incomplete or unknown bytes. Read-only readers do not
install, redrive, change roles or issue credits. `currentLifecycleReader`
also resolves membership, activation and lifecycle at evaluated local
header, checks the owner, and revalidates before returning/applying; its
containing native operation owns rollback. Its *Bound* variant checks the
authenticated complete dependency hash. A prepared body, older current
pointer or retained prior readiness does not grant positive service.

The factory creates the one LocalDependencyGate over the local store with
the CEB decoder installed (`factory/processing/drwaLifecycleSeal.go`).
This describes local availability; SP2-22 and each actual importing owner
still owe canonical route/finality, replay/reorg and supported recovery.
SP2-23 owes exact native G3 producer/ACK/parent binding. No generic
authority boolean, absent record as clear, history scan or timeout.

## Consumer inventory — current native slices and conditional consumers

Each row names the exact check/read source and its unavailable behavior;
conditional means the record/check exists but its admitted native producer,
route or independent dependency is not fully installed in this candidate.
Local hash-bound availability is narrower than lawful final authority.

| Consumer (metachain or execution shard) | Current dependencies and authoritative local source | Unavailable/lagged/unknown behavior; outstanding owner |
|---|---|---|
| Registration intent `registrationIntentVerifier.VerifyRegistration` / `RegistrationIngress.intent` (meta) | No current token CEB yet; exact pre-token intent/network/issuer, G6 current rulebook, scoped authority material, evaluated header and bound intent proofs; registration approval/native lease owners. | Missing/invalid proof or unavailable context refuses before accepting intent. SP2-27/38 owe lawful current source/profile, not request-selected trust. |
| `RegistrationIngress.EnrolmentOperation` (meta) | Exact scoped row, authority body and typed mandate in `enrolmentAuthorityView.ReadScopedAuthority` at evaluated native header. | Refuses unavailable/fault/invalid scope or authority. SP2-27/31/38 actual lawful mandates/current appointments. |
| `RegistrationIngress.AdmissionOperation` (meta) | Exact current scope/lineage/predecessor and decision issuer; `admissionDecisionView.ReadScopedAuthority` and `admissionDecisionMandate.Verify`. | No admission on unknown current scoped authority. SP2-27/31/38 lawful source and M14 issuance/withdrawal owner. |
| `RegistrationIngress.WithdrawalOperation` (meta) | Native scoped-admission record and `withdrawalAuthorityView.ReadScopedAuthority` at evaluated header; current version/order. | Refuses missing/wrong scope, authority or transition context; SP2-31/27 actual M14 current subject proof. |
| `RegistrationIngress.IntentCancellationOperation` (meta) | Same native pre-token intent and cancellation authority in verified scoped view, exact current OPEN intent. | No current proof, closed/consumed intent: refuse. Not already-registered cancellation. |
| `registrationCallVerifier.VerifyRegistration` / `RegistrationIngress.request` (meta) | Exact native intent, manager, immutable creation and support classification, scoped current authorization and evaluated header. No CEB before activation. | Refuses no valid intent/certificate/current scope/support; SP2-27/31/38 actual lawful G6 and M14 (`verifyM14AdmissionCarrier`) still needed. |
| `RegistrationCancellation.CancelBootstrapRegistration` (meta, conditional) | Consumed intent/proposed PA, independent scoped approval, native no supply/setup/roles/OpenEffect/SupplyState proof, protected registry/current BootstrapDeny; mandatory `BootstrapCancellationVerifier.VerifyBootstrapCancellation`. | No installed native verifier, no cancellation; D01/D02 lawful lineage/role/source SP2-38/27 and SP2-33/34 materialization; absence of uninitialized GAS is not clear. |
| `BootstrapReadinessOrigin.VerifyTransition` (meta) | Native consumed association, creation/manager and profile authority material commitments; exact bootstrap action/shard set, no current CEB. | Wrong/unavailable association or binding refuses; lawful local prerequisite producer SP2-27/33/34/38; canonical source SP2-22/23/32. |
| `BootstrapStateOrigin.Replicate` and `Redrive` (meta) | Registered identity and protected origin record; exact retained readiness effect/authority sets and funding. | No exact state/reservation refuses; retries use same retained object. Native legal admission and SP2-22/32/29/79 remain. |
| `BootstrapState.Apply` (shard) | Registry membership, exact readiness binding, explicit type/materialization and no global-burn state, bound delivered programme authority bodies; writes local material through gate. | Missing local prerequisites or mismatched material refuses; actual canonical importer SP2-22/32 and native profile SP2-33/34/38. |
| `RegistrationBindingSource.VerifyAdminEffect` (shard) | Pre-activation registry marker, no lifecycle/pointer, exact PREPARED_CEB genesis type/burn-role readiness leg only; no current CEB exists yet by design. | No member, unreadable or activated state, other effect or unknown leg refuses. This check plus native receipt/route owner must establish the precise first phase; SP2-32/33/34. |
| `activationCallHost.VerifyActivation` (meta) | Exact consumed intent, bootstrap record, current plane/header, installed programme authority sets and exact authority bundle matched against genesis CEB; scoped authorization. | Missing/wrong installed set or context denies; SP2-27/38 legal source and actual canonical installation. |
| `ActivationIngress.activate` (meta) | Native completed bootstrap phase and parent, genesis CEB, exact mandatory manifest/current profile and supplied hash-validated dependency materials; retained capacity before activation. | No proof/material/budget means no native activation. SP2-22/23/33/34/38 canonical readiness and lawful profile. |
| `ActivationStateOrigin.Replicate` (meta) | Own Active parent, exact genesis current pointer/body; retention checks every supplied manifest/other reference by hash, authority sets installed in bootstrap; native funding. | Wrong/missing parent, pointer, body, supplied material or funding refuses. Retention is materialization not generic positive admission; old profile serviceability SP2-29/79/38/46. |
| `ActivationStateOrigin.Redrive` (meta) | Original genesis body/parent and retained exact dependency material and reservation; not new current authority. | Missing/conflicting retained original or funding refuses; no replacement identity. SP2-45/46 retained native service proof. |
| `ActivationState.Apply` (shard) | Same bootstrap binding and paired local ACK record, exact authority bodies already installed, delivered manifest/other material, writes genesis body/current pointer and invokes `VerifyCurrent` over complete bundle. | Absent local ACK/authority/material or mismatch refuses; owner reverts failed application. Duplicate of exact applied activation is historical idempotence, not permission for positive current service. |
| `SetupOrigin.transition` / `OpenPhase` (meta) | Local current lifecycle and CEB, `VerifyCurrentEpoch` derives full commitment; pre-seal phase additionally requires completed readiness funding and native admin fence. | Lag/incomplete CEB/fence/budget refuses opening. SP2-37/38 competent `SetupPreSealAdminFence.VerifyPreSealAdminFence` absent. |
| `LifecycleSealOrigin.VerifyTransition` (meta) | Own lifecycle and current pointer, exact phase coordinates and configured shard set; `VerifyCurrent` compares binding dependency hash. | Missing/wrong bundle, old phase or membership refuses admission; SP2-23 adds exact set/ACK membership. |
| `LifecycleSealOrigin.admit` / emit/redrive (meta) | Current lifecycle plus matching bound seal transition or exact retained funding/leg. | Missing bound CEB/stored control or budget refuses; no fresh identity on redrive. |
| `SetupOrigin` phase presenter `setupPhaseOf.verifyPhaseAcknowledgement` (meta) | Phase-source derives exact current local bundle; canonical ACK/state items for readiness, pre-seal admin, seal and quiescence; pre-seal expected admin CEB hash and currently held fence. | No current phase/material/all required paired items means no bitmap credit. SP2-22/23/32 finality and SP2-37/38 complete source/fence/installation still required. |
| `SetupShard.Produce` — SETUP_READY_ACK (shard) | Native membership/LRC and exact current CEB plus dependency commitment; `withBoundCurrentAndApply` initialization, explicit SupplyState/PositionTrackingState and ACK; same native journal. | Lag/missing/unknown bundle refuses before positive initialization/ACK or rolls back. |
| `SetupShard.Produce` — SETUP_ADMIN_ACK (shard, conditional) | Exact complete current binding as above, prior local readiness, CEB expected admin state, `SetupPreSealAdminSource.VerifyCompletePreSealAdminState`. | No complete source or stale/unavailable material refuses; SP2-37/38 must provide all assignments/effects incl unlisted holders. |
| `SetupShard.Produce` — DRWAQuiescenceAck (shard) | Local current binding/dependency hash, own seal ACK and empty native OpenEffects accumulator. | No exact state or explicit empty aggregate refuses; no inferred empty default. |
| `SetupShard.VerifySetupReadiness` (shard; local setup-only admin and holder-decision consumers) | Local initialized item (epoch, exact CEB hash, supply/position commitments), then `VerifyCurrentEpoch` and exact hash match; experimental requalification generation guard when installed. | Missing/stale item or any current dependency now refuses, read-only. SP2-52 actual setup generation and SP2-32 non-bootstrap admin binding remain conditional. |
| `SetupShard.VerifyLocalSetupAdminFacts` (shard, conditional) | `VerifyCurrentEpoch` matches exact caller's CEB hash, then local pointer/body, registry/global type flags, exact listed holder role/no-code account facts. | Missing any current authority/material/role rejects; no scan or unlisted-holder inference. SP2-37/38 complete native evidence/fence and installation. |
| `LifecycleSeal.Apply` — SETUP_SEALED (shard) | Own current local LRC/CEB and exact dependency binding, readiness source `SealStateItem` derives exact local supply/position state after caller's full gate. | Missing/wrong bound material or local evidence refuses ACK/seal; `SealStateItem` alone is not a standalone P11 admission predicate. |
| `LifecycleSeal.VerifyAdminEffect` — CURRENT_CEB (shard) | Own exact SETUP/epoch and local `VerifySetupReadiness` above; actual effect binding source separately mandatory. | No applicable readiness/current bundle refuses. SP2-32 actual CURRENT_CEB binding source; PREPARED_CEB/TERMINAL require different owner below. |
| `SetupOperations.Seal` (meta) | Local current CEB/authority bundle, valid native header and scoped transition authority, setup completed/funded phase(s), local admin and exact shard evidence; `SetupAdminState.VerifySetupAdminState` reads current body in the containing full lifecycle check. | Missing authority, admin verifier or required proofs denies with no transition. SP2-37/38 install competent admin state/fence/evidence. Standalone admin facts are not a substitute for full lifecycle check. |
| `SetupOperations.Open` (meta) | Same current lifecycle/bundle; exact seal/quiescence commitments, native supply/position, control completion and no blocking owner/fence/emergency restriction. | Missing/unknown any mandatory owner or current head denies. SP2-52/55/56/54/38 actual fence/emergency/admin installation and SP2-58 current plane. |
| `setupLifecycle.advanceState` / `advanceOwned` (meta, structural) | `currentLifecycleReader.withCurrentAndApply`, exact local authority bundle, authenticated completed phase(s), owning state transition and header. | No current bundle or complete phase refuses/rolls back; SP2-23 G3 and SP2-37/38 native phase gate. |
| `setupInitialization.initializeState` / `initializeOwned` (shard) | Current lifecycle/bundle, explicit local initial SupplyState/PositionTrackingState and plan, native journal; no prepared-only initialization. | Missing body/material/header or precondition refuses no partial init. SP2-36/38 native materialization. |
| `setupLocalStateReader.withInitializedState` (shard) | Current lifecycle/bundle plus exact local SupplyState/PositionTrackingState bound to token/family/origin/plan; caller holds same owner. | Missing/unknown required state denies, not zero. This is common read contract for next consumers. |
| `executeMetadataMutation` (shard, conditional) | Exact current CEB/lifecycle via `withCurrent`, native token storage, schema/profile/role facts from owning mutation route. | Unavailable dependency/unsupported mutation refuses in native boundary. SP2-40/51/32 actual metadata/profile and route installation. |
| `supplyNativeOperation.executeOwnedBound` / ordinary increase/decrease (regulated, shard) | `withInitializedState`: CEB, supply origin, local SupplyState/positions, operation policy and native accounting. | Missing bundle or unavailable state denies before native mutation; SP2-35/36/49 actual authority/cap/role predicates and route. Ordinary non-DRWA flow unchanged. |
| `executeVerifiedSupply` / terminal decrease (shard, conditional) | Same local state, exact CEB/terminal lifecycle, authoritative origin/cap evidence and signature/nonce via verified owner. | No current bundle or terminal evidence refuses; SP2-49/48/61 terminal policy and installation. |
| `executeProgrammeSupply` (shard, conditional) | Same exact local state, current programme supply policy and actual factor/permission source. | Missing/unknown local materials or policy refuses; SP2-48/49 current financial-crime and approved supply route. |
| `routeNativeOperation.executeOwnedPositions` (shard, conditional) | `withInitializedState`, exact local current CEB and position state, native parsed legs and closure policy. | Missing dependency/lifecycle/position state or unsupported route refuses before effect/rolls back. SP2-46/48/50 route composition and authority. |
| `directHolderRoute.execute` (shard, conditional) | `withCurrent` current bundle and OPEN, exact same-shard native transaction, local final holder eligibility/financial-crime heads plus authentic account/control facts and position state. | Missing head/bundle, wrong epoch or unknown native fact denies. SP2-41/42/43/44/50 native holder inputs/route installation; no general remote positive route. |
| `checkOwnedDestinationHolderFactors` (shard, conditional) | `withBoundCurrentAndApply` exact local recipient, current CEB/dependency hash and header; `destinationHolderFactSource.CurrentDestinationHolderFactors` local decisions/control epoch, never source-carried approval. | Missing current bundle or reader/factor denies; SP2-41/42/43/44/46 actual current decision writer/read and route. |
| `HolderDecisionAdmission.Admit` (shard, conditional) | Exact current bundle with `VerifyCurrentEpoch` and `withBoundCurrentAndApply`, local header, lifecycle/ready/currentized target, plane, recovery fence, predecessor, current scoped authority/account. | Missing any source, no local initialization/currentized state, unavailable/stale bundle denies. SP2-41 native inputs; SP2-55/58 recovery/plane owner; SP2-42/43/44 final writer classes. |
| `stageOwnedHolderDecision` / holder finality owner (shard, conditional) | Admission predicate above, exact pending/final head and native finality provenance before stage/promotion. | No native admission/owner/current state refuses; SP2-22/41/42/43/44 canonical and write integration. |
| `requalificationRecords.plan` / prepare / advance (meta and shard, conditional) | Exact source current CEB, complete target dependency material, current scoped authority/ownership, GAS/phase/fence state, evaluated native header. Prepared target never supplies current service; prepared material is checked before becoming current. | Missing current/target bundle or canonical phase/plan/fence denies. SP2-52 actual GAS action, native phase owner and `requalificationHost`. |
| `requalificationRecords.VerifyCurrentizedTarget` (shard, conditional) | Explicit currentized/executed owner head and target epoch/hash, exact retained dependency commitment in local gate. | Old, merely prepared, cancelled, missing or incomplete target refuses; SP2-52 owner and SP2-41 consumer installation. |
| `requalificationRecords.CurrentSetupFenceBinding` (meta, conditional) | Explicit ordinary requalification head plus applicable recovery owner/head, exact current local CEB, `requalificationHost.CurrentFences(token,epoch,hash)` authenticates inactivity and exact root roster. | Unavailable owner/roster/current bundle denies or cannot establish inactivity; no missing recovery record interpreted as clear by recovery owner. SP2-52/55/56 actual host. |
| `requalificationRecords.CurrentSetupRootFence` / `SetupCurrentFenceVerifier` (meta, conditional) | `requalificationHost.CurrentRoot(lineage)` exact applicable current root observation; current binding + explicit prepared-owner/recovery/root conditions. | Nil, unknown, mismatched, active root or unavailable binding denies; SP2-56 actual root reader and applicability, SP2-52/55 actual owner install. |
| `RootOpenFenceCheck.VerifyNoBlockingRootFence` (meta or relevant local root check, conditional) | `RootEffectivityReader.ReadVerifiedRootEffectivity(token,epoch,cebHash)`: actual lineage roster, current pointer/target and explicit proved absence or fully acknowledged terminal transition. | Unknown/absent observation or any nonterminal fence denies; not full OPEN authorization. SP2-56 no actual implementation. |
| `programmeRecoveryRecords.planRead` / `write` (meta/shard, conditional) | Source current CEB and all target authority/material, exact scoped lost/successor role and GAS/protected slot, native phase/read/finality from recovery host. | Missing material or proof refuses; SP2-55 actual host/route/phase owner. |
| `programmeRecoveryRecords.VerifyHolderDecisionFence` (shard, conditional) | `VerifyCurrentEpoch` plus explicit native recovery head, inactive phase/ordinary owner and same local epoch/hash; missing head not inactive. | Active/unknown/lagging/absent head or dependency refuses. SP2-55 native construction and `SetFence` under SP2-41. |
| `programmeRecoveryRecords.terminalAttestation` (meta/shard, conditional) | Exact current CEB bundle, native ATTESTED head and WIND_DOWN_SEALED LRC, fresh actual all-shard terminal attestation receipt. | Missing/later/different epoch or absent attestation denies; SP2-55/61 native terminal and recovery owner. |
| `EmergencyHeadOwner.StageToken/StageLocal` (meta/holder shard, conditional) | Exact canonical prior head + local `EmergencyHeadPolicy.CurrentEmergencyContext` (current CEB/profile/lifecycle/plane), `ReadEmergencyProfile`, current scoped authority and native header. | Missing/unknown context or predecessor, invalid authority, unsupported plane denies; SP2-54/58 actual native context/profile/authority and phase integration. |
| `EmergencyHeadOwner.StageReplica` and `VerifyPromotion` (shard or owner, conditional) | Exact canonical local current/pending head, retained predecessor/context/profile and `EmergencyReplicaAuthority.VerifyEmergencyReplica` for actual protected carrier. | No verified source/local context or changed unsupported plane refuses; original pending candidate retained, not silently applied or cleared. SP2-22/54/58/32 native context/finality/route. |
| `SetupTokenEmergencyVerifier.VerifyTokenRestrictionInactive` (meta, conditional) | `EmergencyHeadOwner.CurrentTokenEmergencyHead` reads native current token restriction; independent exact subject/scope/inactive/zero-mask. | Missing/pending-only/active/unknown head denies (never absence as clear); SP2-54/38 production owner/consumer installation remains. |
| `SetupEmergencyInitialization` (meta, conditional) | Actual `SetupEmergencyInitializationOwner` current token head, exact current CEB, explicit authenticated never-established/no-pending-successor fact. | No proof of inception or unavailable owner refuses; cannot overwrite any earlier state. SP2-54/38 competent initialization owner. |
| `LifecycleSeal.VerifyAdminEffect` — PREPARED_CEB and TERMINAL (shard, conditional) | Local lifecycle plus actual prepared or terminal plan dependency/authority binding source; current CEB alone cannot authenticate it. | Current registration-only binding source refuses these live-token effects; SP2-32/52/61 must supply exact prepared/terminal owners and gate before any admitted route. |
| `LifecycleSeal.Apply` — WIND_DOWN_SEALED (shard, conditional) | Native retirement plan/terminal dependency bundle, local CEB and effects/supply/roles, exact family binding; terminal family specific source. | No qualified native terminal consumer/owner; SP2-61/23/32 actual terminal reader/phase proof. No setup proof substituted. |
| Plane entry, repair, exit and release/profile readiness (meta/shard, not installed) | Exact ordered native plane state and approved versioned release manifest/profile/authority, applicable current root and recovery fences, local body/dependencies before each typed readiness ACK. | Unknown/missing/lagging plane or target material denies positive service; SP2-58/57 actual plane/release owner and SP2-56 root fences; SP2-23 exact G3 source and ACK. |
| Checkpoint/resync, diagnostic recovery and transitive consumers (not admitted) | Actual canonical checkpoint/native history, restored local protected roots and exact retained current/pending/authority/dependency/ACK/funding state of each partition. | Unqualified mode stays excluded; missing proof does not become clearance. SP2-59/22, O-10 B separate checkpoint-source approval. |

No implied obligation to force all-shard convergence before a lawful local
writer that is expressly allowed by F07. Its positive predicate must be
current on that local shard; full convergence is mandatory before the
corresponding resume/phase-completion. Receipt replay is not a current
authorization. Ordinary non-DRWA execution remains unchanged.

## Producer/installation gaps and evidence

* **Root, SP2-56:** the root effectivity verifier consumes an authenticated
  `RootEffectivityReader.ReadVerifiedRootEffectivity(token,epoch,cebHash)`.
  The requalification host needs `CurrentFences(token,epoch,hash)` with
  the complete applicable root lineage roster and `CurrentRoot(lineage)`
  with exact current, explicit absence or fully cleared terminal state.
  No concrete production implementation of these interfaces in the
  round-18 tree. The root native key/lineage owner and all four G3 phases,
  local applicability and supported finality/funded replication remain.
* **Recovery, SP2-55/52:** `programmeRecoveryRecords` and
  `VerifyHolderDecisionFence` exist and can read the actual protected
  recovery head + current CEB. No non-test construction of the owner;
  its mandatory `programmeRecoveryHost.Verify(context,token/action,
  payload,evidence)` (actual loss/possession, authority, native phase and
  terminal predicates) and `Reserve` are not supplied by an admitted
  native owner. The `requalificationHost.CurrentFences/CurrentRoot`
  boundary and SP2-41 `HolderDecisionAdmission.SetFence` remain unwired.
* **Emergency, SP2-54/58:** `EmergencyHeadOwner.CurrentTokenEmergencyHead`
  is an actual protected pending/final reader and `SetupTokenEmergencyVerifier`
  consumes it; the finality/import and read semantics are exercised by
  existing owner tests. Missing native `EmergencyHeadPolicy.CurrentEmergencyContext`,
  `ReadEmergencyProfile`, `VerifyEmergencyAuthorization`,
  `EmergencyReplicaAuthority.VerifyEmergencyReplica`, and actual
  established plane owner / exact lawful current CEB and root-scope
  policy. No non-test `NewEmergencyHeadOwner` or
  `SetupOperations.SetEmergencyHead` call. No approved pending-release
  service across FAIL_SAFE; unsupported crossing refuses and retains,
  not a clear head or accepted cross-boundary completion.
* **Shared dependency producers:** SP2-27/31/38 lawful appointed
  `scopedAuthorityReader.ReadScopedAuthority`, M14 and G6 native current
  support, SP2-22 authenticated canonical import and reorg, SP2-23 native
  family transition/source/paired-proof interfaces, SP2-32/29/79/45/46
  complete same-leg funding/protected receiving and retention,
  SP2-41/24 actual evaluated native header and holder gate. T29's
  persistence/funded/observable conflicting ACK and recovery carries
  remain; a local trie reopen is not whole-network or power-loss proof.

Tests for the available SP2-26 slice:

- `TestQualSP226F6SetupReadinessRequiresCurrentBundle`: actual
  AccountsDB and setup shard producer, all three shards; independently
  expected complete dependency commitment, each missing dependency,
  native selected read error, lag, ordinary next-epoch component install,
  inconsistent old readiness hash, same read-only decisions after fresh
  AccountsDB/consumer reopen. No root/journal mutation on either read.
  Actual coded profile parser, lawful authority and canonical delivery
  are not established by its synthetic material.
- `TestQualF1LocalAdminFactsReadNativeState`: existing native local
  role/type/flag/code facts plus absent authority and absent dependency
  refusals. All original assertions retained; not complete unlisted-holder
  or global effect proof.
- `TestQualSP226F6RecoveryFenceRequiresCurrentBundle`: concrete recovery
  record owner and OPEN fence consumer, independent successor CEB
  commitment, current successor allowed only after structural completion,
  every unavailable successor material refuses both reads without state
  writes. Scope/authority/GAS/finality and root observation are fixture
  predicates; no claim of native recovery installation.
- `TestQualDRWAProgrammeRecoverySealedThreeShards` covers recovery
  lag/terminal refresh with the same fixture limits; `TestQualF1EmergencyHeads`
  and `TestQualF1EmergencyHeadRestartAndPendingCrossing` exercise the actual
  emergency pending/final owner and explicit inactive read, but not the
  missing lawful native policy/plane. `TestQualF3RootEffectivity*` covers
  the structural root check only, not an independently authenticated root
  producer. `TestQualSP238GateWithTheCEBDecoder` and
  `TestQualDRWACurrentLocalDependencies*` cover common read/refusal,
  snapshot and restart cases with the documented fixture inputs.

The table does not waive the full P11 requirement before each actual
consumer. Unbuilt routes retain their stated owner interface requirements;
no later stage is permission to defer an earlier admitted positive consumer.
