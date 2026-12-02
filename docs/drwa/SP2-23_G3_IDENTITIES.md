# SP2-23 — G3 identity inventory (construction, not acceptance)

Basis: Plan L500; Architecture v4.2.8 §3.1 AM-011/AR-15 (L1034–1054),
E.17.1–E.17.5, L11041 and IA-07 L11110. Source baseline (published round 18):
`e5ddc37e955005869b16429b866a9f6eae457ff9`. The earlier F6 inventory was
constructed at `532971d0f25c18a2153141368dcd57fccb3b15f4`. The names and encoding below are
the existing experimental implementation, not a production wire allocation.

## Exact common identity and binding

Let F denote the existing deterministic length-framed record encoding,
H the configured record hasher, and U32/U64 big-endian integers.
`convergenceRecords.encode` provides the progress key
`DRWA@convergence@ + F(family, action, phase, lineage)` in the protected
system account namespace. Legacy CEB_CURRENTIZATION/CURRENT_ACK alone has
no lineage or predecessor field and uses F(family, action, phase). The
canonical host's receipt identity is H of those same framed fields. The
binding, independent of that key, is:

```
F(family, action, digest, phase, token, U64(version), target,
  dependencies, H(F(U32(shard0), ...)), F(U32(shard0), ...),
  lineage, predecessor)
```

For the legacy pair the final two fields are omitted. Action, digest,
target, dependencies and set commitment are hash-sized. Execution shards
are sorted, distinct, nonempty, and exclude the metachain. The configured
three-execution-shard test set is {0,1,2}, not an assumed production count.
The metachain owns creation, durable progress, finality verification, parent
commitment and completion; it is not an extra bitmap bit. Its own required
local state must be verified by the producer/consumer.

The ACK is F(binding, U32(shard), H(executed shard header)); the protected
shard ACK item is keyed by H(binding), with value H(F(binding,U32(shard))).
The native metachain reader authenticates result/header/trie proof in the
consuming block. A family-specific paired state item must also be checked
where required, not replaced by the ACK item. The bitmap records one credit
per required shard. Matching duplicate is idempotent; absent credits remain
pending. Completion retains the exact binding hash and parent commitment,
with no reuse following compaction. These are common mechanics, not proof
that any particular family has a lawful owner, native carrier or adequate
identity derivation.

## Registered experimental pairs (29)

Each phase in this table is a separate key under the exact family spelling.
For rows marked missing, the common key formula is implemented **only**;
the canonical action/lineage/predecessor cannot be specified as an actual
native producer identity until its accountable owner supplies it. No
synthetic action or invented counter is a substitute.

| Family | Phase (each distinct) | Native action / lineage / predecessor and owner |
|---|---|---|
| BOOTSTRAP_READINESS | TYPE_PROFILE_READINESS | Consumed intent id / F(network, token, id, digest, CONSUMED) / hash of exact token-intent association. BootstrapReadinessOrigin. |
| SETUP_LIFECYCLE | SETUP_READY_ACK | Setup action / setup lineage / CEB hash. LifecycleSealOrigin. |
| SETUP_LIFECYCLE | SETUP_ADMIN_ACK | Setup action / setup lineage / H(lifecycle record SETUP). LifecycleSealOrigin; round-18 Q9 fallback B. |
| SETUP_LIFECYCLE | SETUP_SEALED | Setup action / setup lineage / H(lifecycle record SETUP). LifecycleSealOrigin. |
| SETUP_LIFECYCLE | DRWAQuiescenceAck | Setup action / setup lineage / H(lifecycle record SETUP_SEALED). LifecycleSealOrigin. |
| SETUP_LIFECYCLE | OPEN | Setup action / setup lineage / H(lifecycle record OPEN), predecessor SETUP_SEALED. LifecycleSealOrigin and SetupOrigin OPEN paired-application and terminal-outcome completion; distinct phase key. |
| CEB_CURRENTIZATION | CLOSURE_ACK | Missing native GAS owner, SP2-52. |
| CEB_CURRENTIZATION | DRWAQuiescenceAck | Missing native GAS owner, SP2-52. |
| CEB_CURRENTIZATION | REQUALIFICATION_ADMIN | Missing native GAS owner, SP2-52. |
| CEB_CURRENTIZATION | ADMIN_QUIESCENCE_ACK | Missing native GAS owner, SP2-52. |
| CEB_CURRENTIZATION | PREPARED_ACK | Missing native GAS owner, SP2-52. |
| CEB_CURRENTIZATION | CURRENT_ACK | Legacy action identity, no lineage/predecessor fields; missing native GAS owner, SP2-52. |
| CEB_CURRENTIZATION | continuation | Missing native GAS owner, SP2-52. |
| requalification continuation/cancellation | cancellation-fence | Missing authenticated original cancellation and successor owner, SP2-52. |
| requalification continuation/cancellation | CLOSURE_ACK | Same missing owner, SP2-52. |
| requalification continuation/cancellation | DRWAQuiescenceAck | Same missing owner, SP2-52. |
| requalification continuation/cancellation | CURRENT_ACK | Same missing owner, SP2-52. |
| requalification continuation/cancellation | continuation | Same missing owner, SP2-52. |
| RECOVERY_CEB | PREPARED_ACK | Missing recovery CEB producer, SP2-55/52. |
| RECOVERY_CEB | CURRENT_ACK | Missing recovery CEB producer, SP2-55/52. |
| RECOVERY_REBIND_FENCE | FENCE_ACTIVATION_ACK | Missing recovery fence producer, SP2-55. |
| RECOVERY_REBIND_FENCE | FENCE_CLEAR_ACK | Missing recovery fence producer, SP2-55. |
| ROOT_SUCCESSION | ROOT_FENCE_ACK | Missing root lineage and governed successor owner, SP2-56. |
| ROOT_SUCCESSION | ROOT_TARGET_READY_ACK | Same missing owner, SP2-56. |
| ROOT_SUCCESSION | ROOT_CURRENT_ACK | Same missing owner, SP2-56. |
| ROOT_SUCCESSION | ROOT_FENCE_CLEAR_ACK | Same missing owner, SP2-56. |
| RETIREMENT | WIND_DOWN_PREPARATION | Missing native retirement owner, SP2-61. |
| RETIREMENT | WIND_DOWN_SEALED | Missing native retirement owner, SP2-61. |
| RETIREMENT | TERMINAL_ATTESTATION | Missing terminal owner, SP2-61 and refresh SP2-55. |

Bootstrap uses version 1, digest = immutable consumed intent digest,
target = H(F(F(token,id,BootstrapDeny), requested token family, creation
profile, manager,{1})); dependencies commit the authority references and
creation/public-schema/network profiles. Registration retains the creation
receipt and reserves the progress record. Activation checks the exact
complete readiness parent and separate metachain role absence. Retry is
bound to that consumed intent and token, not a fresh version.

For all setup phases, action = H(F(SETUP_LIFECYCLE,token,U64(CEB epoch),
CEB hash)), lineage = F(token,U64(CEB epoch),CEB hash), digest = CEB hash,
version = CEB epoch, target = H(F(token,U64(CEB epoch),current lifecycle)),
and dependencies = current local dependency commitment. Each phase has its
own predecessor as in the table. The separate phase labels distinguish
readiness and pre-seal admin, and seal and quiescence, even with the same
target. The pre-seal admin phase uses the same CEB epoch, with current and
predecessor lifecycle SETUP. Its paired state item is keyed by H(binding)
under the protected setupPreSealAdmin prefix; its value commits
F(binding,U32(shard),expectedTokenAdminStateHash) from the exact current
CEB. The metachain requires the retained readiness credits AND terminal
control funding before opening it, and verifies a currently held pre-seal
admin fence at credit and seal. A native producer and fence interface exist,
but SP2-37/38 must provide and install competent
SetupPreSealAdminSource.VerifyCompletePreSealAdminState and
SetupPreSealAdminFence.VerifyPreSealAdminFence, covering all assignments
and mutation origins, not a fixture or an empty effect set. SP2-38 also
still needs SetupOperations.SetAdminStateVerifier. The pre-seal phase is
registered by the synthetic factory configuration, not proof that these
predicates are installed. A new epoch must derive new
readiness/seal identities. The native setup owner checks the phase and
current CEB, the dependency commitment, shard list AND set commitment.

Continuation entitlement storage binds H(F(family,token,predecessor)) to
the admitted phase identity; this alone cannot establish the lawful
predecessor outcome or authorize another phase. Native successor and
completion composition are open.

## Required but not registered

- Plane entry/readiness/repair/exit and release/profile readiness: §2.4
  genesis transition_id=0 is initialization only; §E.17.4 demands a first
  non-genesis identity and each readiness/release ACK. No native family,
  phase names or non-genesis identity assigned in this baseline. SP2-58
  must supply the canonical plane action/transition and release readiness
  producer, with SP2-57 profile inputs and SP2-56 root fence compatibility.
- Additive restriction/lift crossing into FAIL_SAFE: SP2-54 provides the
  exact original restriction/action identity, predecessor version,
  canonical authority/effect record and retained state; SP2-58 supplies
  the ordered plane boundary and admissible service predicate. Q54.3:
  investigate retention of the original K, do not apply a pending lift
  in FAIL_SAFE, do not reinterpret or discard it. A replacement or fallback
  requires a fresh owner decision. Round 18 has the EmergencyHeadOwner current head reader and pending/final
  record implementation. VerifyPromotion refuses unsupported context changes
  without disposing of the pending record; the native owner test
  TestQualF1EmergencyHeadRestartAndPendingCrossing demonstrates retention on
  refusal and subsequent evaluation in the original NORMAL context, with a
  synthetic plane source. This is not positive native plane crossing proof;
  SP2-54/58 must supply lawful ordered context and admissible service.
- Bootstrap/resync/diagnostic recovery: SP2-59 must supply the authenticated
  checkpoint and recovery-to-canonical-state adapter; SP2-22 owns the
  canonical finality/reorganisation predicate. No new recovery identifier
  may be inferred from a restarted process.

## Round-18 native dependency recheck

The only concrete ConvergenceFamilyOwner implementations remain
BootstrapReadinessOrigin and LifecycleSealOrigin. The new admin phase
therefore increases the native-coordinate coverage but not the number of
implemented family owners. programmeRecoveryRecords.VerifyHolderDecisionFence
exists as an internal reader; there is no production construction of
newProgrammeRecoveryRecords or recovery phase adapter in this candidate.
EmergencyHeadOwner.CurrentTokenEmergencyHead exists, but neither a production
NewEmergencyHeadOwner call nor SetupOperations.SetEmergencyHead installation
exists. SP2-55 and SP2-54/38 must provide the respective native constructions
with lawful context, not substitute fixtures. Open-intent cancellation is
not bootstrap cancellation of an already-consumed intent; the native open
intent ordering test TestQualF1Item8CanonicalCancellationRegistration is
separate. RegistrationIntentOwner.WithBootstrapCancellation still has no
non-test caller. The M14 verifier still has no non-test call site.

## Open-item interface and owning row map

| Audit open item | Row | Exact boundary still needed |
|---|---|---|
| Native G6 profile | SP2-27 / SP2-38 | Actual current rulebook support and original G6/native genesis appointment proof into the registration approval owner; no synthetic profile admission. |
| Lawful scoped appointments; M14 issuance/withdrawal | SP2-27 / SP2-31 / SP2-38 | Native competent current scoped predecessor/successor appointment and M14 canonical issuance and withdrawal proof to the scoped-admission and registration-authorization readers; epoch evaluated at exact transition per Q8a. |
| Native materialization | SP2-34 / SP2-33 / SP2-38 | Exact native type/profile, manager, registry membership and zero burn-for-all local application commitment used by BootstrapReadinessOrigin and actual shard readiness producer for each token family. |
| Canonical ACK | SP2-22 / SP2-32 plus producer row | CanonicalResultReader's authenticated S/result/root/H/M/B source and each native producer's ConvergenceAckWriter application together with PhaseAcknowledgementCheck for actual target/effects, including setup-control (Q8b). |
| Funded receiving and retention | SP2-29 / SP2-79 / SP2-32 / SP2-45/46 | CarrierFunding retained per-leg source/destination/outcome/completion pricing, G6 serviceability across profile changes, durable native redrive and receiving journal for the actual family. |
| Dependency adapters | SP2-26 / SP2-41 / SP2-24 | LocalDependencyGate.VerifyCurrent and exact current dependency commitment at phase application, actual header-time source, current native account/authority, per-family adapters. |
| Requalification and cancellation | SP2-52 | ConvergenceFamilyOwner.VerifyTransition for CEB and continuation, PhaseTransitionSource for retained original K, canonical cancellation outcome and durable predecessor entitlement, exact per-shard state ACK and atomic successor/retirement handoff. |
| Recovery and root | SP2-55 / SP2-56 | ConvergenceFamilyOwner.VerifyTransition and PhaseTransitionSource for recovery CEB/rebind fence and root lineage; lawful generation and currentness, activation/clear ordering, native all-shard ACKs and retained parent. |
| Retirement, WIND_DOWN_SEALED | SP2-61 | Native ConvergenceFamilyOwner.VerifyTransition and PhaseTransitionSource for terminal plan, no-supply/no-role/setup/SupplyState/OpenEffect and terminal attestation evidence, atomic retirement and prior-pending reconciliation. |
| Crossing boundaries | SP2-52 / SP2-54 / SP2-55 / SP2-56 / SP2-58 / SP2-61 | The actual owning family's retained original binding and lifecycle/plane ordering reader; native protected action eligibility in each phase at the boundary, no pending lift during FAIL_SAFE. |
| P17 coordinator run | SP2-68 | Exact integrated route census and full native processor/recovery/ordinary-path qualification. |

The map identifies dependencies/consumers; it does not transfer SP2-23's
integration ownership or waive the explicit SP2-22 completion dependency.

## Test traceability and limitations

- TestQualSP223F6AllRegisteredIdentityNamespaces: independent common-key
  encoding/uniqueness check for 29 pairs, no native owner claim.
- TestQualSP223F6PreSealAdminIdentityAndLag: independently framed admin
  coordinates and exact key, retained three-shard funding and paired-state
  progress with reordered/duplicate credits, no premature completion. The
  completeness and fence predicates remain fixture inputs.
- TestQualSP223F6SetupIdentityAcrossNativeSeal and TestQualSP237OriginRefusals:
  native setup owner exact seal/quiescence coordinates and predecessor
  lifecycle; exact required-set commitment verification.
- TestQualSP238BootstrapReadinessTransitionDefinition,
  TestQualSP238BootstrapFamilyOwnerAdmitsOnlyTheRegisteredTokensPhase,
  TestQualSP238OneWorldFromTheRegistrationsLegsToActivation: bootstrap
  native owner, exact association, lag and all-shard completion in the
  constructed finality environment.
- TestQualSP238SSetupPhasesOpenedFundedAndCredited,
  TestQualSP238SReadinessAcknowledgementsReorderedDuplicatedAndAcrossRestarts,
  TestQualSP238SSealIsCreditedOnlyOverTheShardsAttestedState,
  TestQualSP237SetupSealComposition and
  TestQualSP238SFromTheSealToOpenOnTheFactoryBuiltWorld: setup
  native phase owners, partial/monotonic credit, completion and lag,
  paired proof, funded legs and setup lifecycle ordering. Some authority
  and finality dependencies are fixture inputs; not independent real-network
  or lawful all-family evidence.
- TestQualSP223ReplayAfterRestartAndCompaction and the existing SP2-23
  fixture-owner tests cover common host mechanics only. They do not prove
  missing native owners, all-family cancellation or retirement.

SP2-23 is not closed by this inventory. Every absent native family requires
exact-owner integration, tests against the owning code (not a fixture
owner), and subsequent exact-candidate qualification.
