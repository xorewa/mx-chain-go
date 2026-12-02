# SP2-24 — evaluated-header consumer inventory (round 17)

SP2-24 (Plan L514, Part A F.2.1/N-02/M-04) depends on T05, T42 and
SP2-22. The installed native block hook is the sole source of typed
current time. The production lexical inventory and confinement guard
are `TestQualF2SP224TimeConsumerInventory` and
`TestQualSP224OneClockAndOneTimeSourceInProductCode`. The first lists
the direct types, immutable historical-coordinate reads and executing-block
owners; the second rejects any other clock and source handoff. The inventory
is a source census, not a claim of end-to-end admission.

## Current time and its propagation

Files below are relative to `process/drwa/` except the factory group.
The same capability is validated against its native owner, store, locus
and original rollback operation, not accepted from a caller or from a
serialized previous block. A duration or expiry field in a record is not
itself an independent clock.

| Owning group | Source files in census | Binding |
|---|---|---|
| Single clock and adapter | headertime/evaluatedHeaderTime.go; evaluatedHeaderTime.go; factory/processing/drwaHeaderTime.go, drwaClassification.go, drwaPhaseDrivers.go, drwaSetup.go | Native hook installation, hash-bound immutable context; factory hands the same hook to consumers; typed view only. |
| Registration, issuer, programme and bootstrap | registrationAdmission.go, registrationApproval.go, registrationCandidate.go, registrationRecords.go, registrationVerifier.go, registrationIngress.go, registrationIntentIngress.go, registrationCancellation.go, registrationEnrolmentIngress.go, registrationAdmissionDecisionIngress.go, registrationWithdrawalIngress.go, bootstrapProofMechanics.go, programmeAuthorityInstallation.go, admissionWithdrawal.go, scopedAdmissionRecords.go, m14AdmissionCarrier.go | Meta original evaluated operation and retained inclusive proof/decision windows; exact authenticated carrier subject obtains typed `at` from owner, not the carrier. D02 cannot be replaced by a caller-provided time. |
| Independent authority/certificate/GAS | authorityConstitution.go, authoritySetVersion.go, certificateContract.go, governedActionRecords.go, governedActionTime.go, protectedAdmission.go | Meta source-owned lease/current authority; inclusive certificate, exclusive GAS upper bound; class-window/earlier bound derived from typed arm coordinate. |
| Source grant | sourceGrantRecords.go | Exact enrolled shard locus and context; debit only before E. Canonical unused closure and consumed re-observation are distinct. No timeout proves non-consumption or settlement. |
| Activation and native protected lease | activationClassHost.go, activationHost.go, activationIngress.go, activationRecords.go, leaseOperations.go, nativeClassification.go | Existing native evaluation, current metachain dependencies; activation/driver/lease proves its own header and original journal; ordinary route does not require typed time. |
| Holder and destination | holderDecisionAdmission.go, holderDestinationFactors.go, transferAuthorization.go | Holder-specific current dependency and typed shard context; inclusive holder factors; destination's actual current header, never the source carrier's clock. |
| Current CEB, supply/position, metadata | currentLifecycle.go, setupLocalState.go, routeAdmission.go, supplyNativeOperation.go, metadataNativeMutation.go | Original private operation and exact shard current lifecycle; no independently sampled round. Native internals use their unchanged native hook; final typed capability revalidation rolls back on replacement. |
| Scoped re-admission (SP2-31) | scopedReadmission.go | Checks the exact current evaluated context, predecessor history and authority/coapproval on admission or withdrawal; no independent time sample. |
| Native lifecycle receipts (SP2-80) | nativeLifecycleReceipt.go | Receipt accounting under the verified original lease, with the native evaluated context; not an alternative admission clock. |
| Privileged stages (SP2-30) | privilegedStageCurrent.go | The consuming stage binds the exact evaluated native operation, independently selected canonical result and governing action; no submitted proof selects the execution context. |
| Setup/phase | phaseDrivers.go, setupDrivers.go, setupInitialization.go, setupLifecycle.go, setupOperations.go, setupShard.go, setupCurrentHost.go, setupTransitionHost.go | Native owner-bound current operation and readiness/phase bindings; no expiry substitutes for missing final ACK. |

## Native historical identity, not a current clock

The following exact coordinate reads verify an authenticated historical
header's round/epoch or genesis identity; they do not establish current
certificate, policy or F06 time:

- canonicalResult.go, nativeTransactionProjection.go, nativeResultCarrier.go,
  nativeBootstrapIntentOutcome.go, nativeMetaResultObservation.go: canonical
  S/H/M/B result/projection/observation evidence (SP2-22).
- sourceReceipt.go: native historical receipt coordinates from the authenticated header.
- deploymentIdentity.go, initialProgrammeGenesis.go,
  factory/processing/drwaNetworkIdentityStartup.go: exact genesis/identity.
- finalityImport.go: captures executing block epoch; `ExecutingBlock` checks
  current execution identity/hash and fails closed after EndBlock.
- headertime/evaluatedHeaderTime.go: the sole typed coordinate producer.

The native executing-block owner is consumed by adminEffectOrigin.go,
burnForAllReadiness.go, carrierFunding.go, convergenceCanonicalHost.go,
dependencyRetention.go, emergencyHistory.go, emergencyReplication.go,
nativeLifecycleReceiptEvidence.go, registrationEffectsOwner.go,
setupAdminMutationFence.go, sourceReceipt.go and supplyEvidence.go.
These use the authenticated executing block's consensus epoch for retained
resource/budget accounting or its exact hash/header for canonical result
consumption, not a certificate or grant deadline. This is not an alternate
millisecond or wall clock. Carrier funding and completion depend on exact
retained state, canonical outcome and the original native owner; passage of
time cannot consume/release them (F06-4 + 46-Q4, 46-Q2). SP2-46/50 runtime
value routes remain refusing until their owner proof is qualified.

## Tests and outstanding runtime scope

- `TestQualSP224EvaluatedHeaderTimeConsumerBoundaries` checks inclusive
  certificate, strict GAS upper end and E-1/E/E+1 source cutoff.
- `TestQualSP224SourceGrantRefusesEveryOtherContext` and
  `TestQualSP245SourceGrantContextReplacedByAnotherBlock` check the actual
  source owner and stale-context refusal; `TestQualSP245ConsumedGrantRedriveAfterRestartPastExpiry`
  proves continued obligation not abandoned because of E.
- `TestQualSP224SameHeaderSameDecisionAfterRestart` opens a new account
  database, hook and consumer at retained state; source grant, GAS, scoped
  admission and registration reproduce the same decision.
- `TestQualSP227ConstitutionTimeAndConcurrency`,
  `TestQualSP224AuthorityCheckOwnsItsTimeSource`,
  `TestQualSP278CertificateValidityThroughTheNativeTimeSource`,
  `TestQualDRWAM14AdmissionCarrier` and
  `TestQualDRWANativeResultCarrier_HeaderBinding` cover authority and carriers
  without treating carrier time as the evaluated coordinate.
- `TestQualF4SP243DestinationHeaderFactors` checks all three destination
  domains at the inclusive valid-until boundary and after it; rejects
  another shard's context, foreign same-shard context, and stale context.
- `TestF2SP240CurrentOwner` checks metadata current-owner success, stale
  header, and replacement during the verified policy callback, with exact
  rollback. `TestF2SP240RawMetadataDenial` guards public classification.
- The existing T42 installed factory/header, reset and ordinary regressions
  remain unchanged.

Owner Q2 A selects measured 596000 ms only for the synthetic certificate
profile; F06-1 A needs separately measured class minima/maxima and network
maximum, including lawful earlier limits. No new number or default has been
inferred here. Full validator/localnet runtime restart/recovery and cross-shard
authorization/debit/funding/terminal evidence remains tied to SP2-22,
SP2-45/46 and SP2-50; in particular F06-1 measured windows cannot be inferred
from the synthetic clock tests. M-09 metadata policy, authoritative
per-family propagation and recovery decisions remain with SP2-40 and its
SP2-26/41/44 consumers. This inventory qualifies the existing component
bindings and explicitly leaves uninstalled owners refusing.

## Round 18 composition additions

The census includes eight additional typed files, with the same exact-set
assertion and the same independent one-clock rule:

| File | Binding |
|---|---|
| administrativeTransfer.go | GAS arm's metachain typed start coordinate and class projection expiry; source submission uses the enrolled source grant owner; unused reconciliation uses executeWithHeaderTime and GAS lease. |
| directHolderRoute.go | Direct holder private route uses the original native operation and current lifecycle reader, passing the same context to prelude, fee and holder verifiers. |
| emergencyAuthority.go | Scoped current authority checks obtain the native source's evaluated context and validate with withHeaderTime. |
| programmeRecoveryRecords.go | Current lifecycle operation and exact GAS start window; transition/replica checks execute against the same typed source. |
| requalificationRecords.go | Current lifecycle operation, exact GAS window and current-source validation through the same operation and transition owner. |
| supplyVerifiedOperation.go | Private supply verification uses current lifecycle context and passes its typed source to certificate verification; validity uses its milliseconds. |
| supplyProgrammePolicy.go | Composes the verified supply owner, not another native writer or clock; extracts typed milliseconds from its admitted header for policy predicates. |
| openRedemptionControl.go | Pure typed-coordinate policy comparisons; the composed supply reader supplies its current coordinate. The origin approval helper has no installed product caller. |

emergencyReplication.go is additionally an executing-block owner consumer:
it uses the exact consumer bytes/hash for canonical replica evidence, not
as a validity clock. The SP2-22 increment also authenticates the same
executing-block coordinates for initial finalization staging. The component
and refusal qualification scope is unchanged.

## F1 OPEN composition addition

`emergencyHistory.go:retainHistory` additionally consumes the same
`CarrierFunding.args.Block.ExecutingBlock` owner. It passes only the returned
epoch to the existing retained-record budget, propagating an unavailable
executing-block error; no historical or current validity comparison comes
from that epoch. The exact executing-owner inventory includes this additional
file; the independent one-clock and other inventory assertions are unchanged.

## F6 direct-route producers (uninstalled)

- directHolderNativePrelude.go delegates the actual original-state checks to
  the shard transaction processor under the caller's existing typed context.
- directHolderNativeHost.go passes that same context to the current-profile
  and holder/restriction owners, and uses its evaluated milliseconds for
  the existing C/D factor predicates. No new clock or public admission.
- supplyProgrammeNativeState.go reads the canonical local origin accounting
  under the existing current reader and forwards the same typed coordinate
  to the independent programme policy owner. Accounting is not policy.
