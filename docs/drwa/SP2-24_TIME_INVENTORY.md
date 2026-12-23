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
| Native bootstrap independent-purpose reader | bootstrapAuthorityPurpose.go | For native intent, registration, A126 current-body checks and activation, the shared typed reader passes the same evaluated HeaderTimeContext to the existing scoped current-purpose head owner. That owner verifies the evaluated native scope, exact current role/body and retained predecessor lineage before returning the admitted class; no new clock, validity calculation, authority appointment or class fallback. |
| Source grant | sourceGrantRecords.go | Exact enrolled shard locus and context; debit only before E. Canonical unused closure and consumed re-observation are distinct. No timeout proves non-consumption or settlement. |
| Activation and native protected lease | activationClassHost.go, activationHost.go, activationIngress.go, activationRecords.go, leaseOperations.go, nativeClassification.go | Existing native evaluation, current metachain dependencies; activation/driver/lease proves its own header and original journal; ordinary route does not require typed time. |
| Holder and destination | holderDecisionAdmission.go, holderDestinationFactors.go, transferAuthorization.go | Holder-specific current dependency and typed shard context; inclusive holder factors; destination's actual current header, never the source carrier's clock. |
| Current holder FINAL decision/profile | holderFinalDecisionReader.go | SP2-41 uses only the bound original shard processor's native finality owner and the actual leased evaluated HeaderTimeContext, rechecks the private lock-held executing-header identity and pinned activation coordinates, and applies inclusive decision validity via that same header. No historical clock, caller timestamp, or positive fact from a missing registered class. |
| Native holder current native lineage | holderCurrentLineage.go | Same evaluated original execution identity, native committed predecessor read and exact successful original-import observation. No new clock or external receipt evidence. |
| Native holder current policy installation | holderNativeInstallation.go | SP2-41 uses the existing evaluated native HeaderTimeContext, exact original F07/F1 importer executing identity, activation coordinates, and existing local current lifecycle and dependency owner. No second clock or external final observation. |
| Native holder current competent scope | holderCurrentAuthorityMaterial.go | SP2-41 passes the same evaluated header and native selected predecessor/root, retained activation parent, CEB and exact CDA/FCA L37 scope into the registered decision class policy. Missing independently proven enrollment or the registered SP2-78 nonce source refuses. No roster data or activation record alone constitutes appointment. |
| Native holder current selected C01 data | holderCurrentC01Policy.go | Existing evaluated header and selected native current CEB/plane/enrollment remain mandatory. The same class policy must independently select C01 before F07 consumes Owner216 data; the source C1 comparison is not an appointment, route approval or authority rule. |
| Native protected checkpoint retention | factory/processing/drwaRetainedProtectedCheckpoints.go | Header and result epoch/round are historical coordinates read from the exact pinned native V3 records and compared for equality; they do not select current validity time or create a second clock. |
| Native supply/position locator | process/drwa/nativeSupplyPositionLocator.go | The retained root holder epoch is the native trie storage coordinate used for membership and reopening; it is authenticated by the retained checkpoint owner, not a current-time input. |
| Native certificate-window retention | factory/processing/drwaNativeWindowRetention.go | Historical writer and retained-header reads use the shared typed native millisecond conversion. Current validity uses the original leased evaluated HeaderTimeContext; the supplied evaluated native header must match its identity, shard and typed milliseconds. The origin must not be later than the evaluated header and the upper window boundary is inclusive. No second clock. |
| Native INITIAL own-shard applicability | factory/processing/drwaNativeAcceptedHistory.go | The original retention owner compares the evaluated shard header identity and execution coordinates against the bound selected native ancestry, checks the configured joint enable for the contiguous committed enabled suffix and dormant prefix, and rechecks the same evaluated coordinates. Historical coordinates are not another current clock; this applicability observation establishes neither actual executed release nor complete metachain authority history. |
| Native INITIAL proof consumer | nativeInitialPlane.go | Owner201 evaluates only the original currently leased native header, rechecks the selected predecessor header/result/root under the native chain owner before and after observation and independent proof, binds actual meta genesis and shard-local deployment domain, and requires original retention/history owner completeness and local applicability. No head absence fallback or runtime activation. |
| Native network plane prior head | nativePlanePriorState.go | Owner201 network-only runtime location read is bound to the actual original meta or own-shard selected execution-parent trie under the evaluated header; nonmembership is DATA only, accepted genesis, current owner completeness/history and local applicability remain mandatory. |
| Native holder current control binding | holderNativeCurrentControl.go | The actual classified F07 setup owner and current dependency gate use the same evaluated header source and original native execution-parent observation. A retained CEB/material read binds the current local P12 consumer request, not plane admission, competent enrollment or canonical history; the live retained deployment-domain owner binds the network subject of the P12 request; the actual F5 activation parent intent/completion is compared in the same selected native trie and rechecked in the evaluated state; the runtime applied-plane owner is mandatory and cannot be substituted by genesis or pending state. |
| Native holder writer certificate | holderNativeWriterAuthority.go | SP2-42 uses the exact evaluated header, approved class lifetime, committed predecessor nonce, independently interpreted current CEB and actual scoped certificate verifier; unavailable SP2-78 registration/current authority or policy refuses. |
| Native holder canonical class proof | holderNativeClassProof.go | SP2-42 class uses the exact F2 authenticated execution-parent root and F3 current-block canonical import observation; independently accepted genesis/history/retention and current class resource/policy remain mandatory, with the same evaluated header identity. |
| Native P03 holder decision ingress | holderNativeDecisionIngress.go | The exact classified synthetic original selects the two named operations and obtains the same existing evaluated shard HeaderTimeContext, checks enforcement coordinates and rechecks the same header under the original writer and terminal continuation; no independent clock, currentness or authority from the submitted frame. |
| Native holder original-success association | holderNativeSuccessAssociation.go | Owner214 uses the same evaluated HeaderTimeContext for the private current holder history source interface; it introduces no independent clock or validity calculation. Promotion requires the original importer-selected root and canonical evidence; missing actual same-source history or original terminal owner refuses. |
| Native holder original retained association DATA | holderNativeSuccessData.go | F07 passes the existing evaluated context and detached prior comparison to the original factory source; that source independently selects and rechecks native predecessor and origin, with its existing shared evidence-byte allowance. No new clock, origin success, authority or promotion inference. |
| Native holder success binding (R1 revision 3) | holderNativeSuccessBinding.go | The immutable revision-3 binding record (and the amendment 1 profile link) records the origin's nonce and header milliseconds, written in the same original rollbackOperation as the owner214 association. The origin is FinalityImport's executing block; the coordinates come from the admission source's evaluated HeaderTimeContext, bound to that executing hash and this shard (HeaderIdentity), read under its lease (ExecutionCoordinates, Milliseconds): the route of the executing-block consumers (holderNativeWriter.go stageNativeHolderProfileDecision). For the same header the value equals headertime.NativeHeaderMilliseconds over it (TestQualLaneI2HolderBindingOriginTimeIsTheEvaluatedContext; route pinned by TestQualLaneI2HolderBindingTimeRouteIsPinned). Current reads (currentHolderDecisionSuccess, currentHolderProfileSuccess) use the reading operation's evaluated HeaderTimeContext only to select and recheck committed prior state (withPriorSystemTrieMode, recheckNativePrior); they decode the recorded nonce and milliseconds and compute no time from them. No independent clock, host timestamp or validity calculation. |
| Native standalone D1 current factor | holderNativeClearance.go | Original installed F07 pair consumes the same evaluated header and native current FINAL reader; exact caller-selected current CEB hash and inclusive D1 time/opaque bit are checked, without a separate clock or supply policy. Independent authority, history and applied-plane proofs remain mandatory. |
| Native metachain control parent observation | metaControlPriorState.go | The actual classified metachain processor, upstream selected execution-parent/result and detached system data trie bind to the evaluated native header. Existing plane location and complete minimum genesis bytes are local committed DATA only; the classified metachain additionally compares the exact retained deployment domain and native genesis hash/root plus the same pinned minimum inventory under both genesis and evaluated execution-parent roots, never a complete INITIAL/RUNTIME predicate, per-shard receipt or governance proof. |
| Native holder prior local state observation | holderNativePriorState.go | Existing evaluated original execution identity and activation coordinates bind a read-only native execution-parent root observation. Neither this source nor absence of a record establishes accepted genesis, independent historical completeness or canonical holder authority. |
| Native holder profile/decision writer | holderNativeRegistry.go, holderNativeWriter.go | SP2-42 uses the same F07-bound original shard finality owner and the current evaluated header identity; the executing block hash must match before its typed epoch and round can be used for pinned activation. The same evaluated header is passed to the independently owned first/current profile account-control source; no raw absent/final fallback. No caller clock, alternate owner or historical timestamp. |
| Current CEB, supply/position, metadata | currentLifecycle.go, setupLocalState.go, routeAdmission.go, supplyNativeOperation.go, metadataNativeMutation.go | Original private operation and exact shard current lifecycle; no independently sampled round. Native internals use their unchanged native hook; final typed capability revalidation rolls back on replacement. |
| Native direct FT source | nativeDirectFTSource.go | Uses the selected original route's evaluated HeaderTimeContext for source-only current native policy, position writer and exclusive source carrier owner; no historical or independent time source. |
| Native direct FT recipient settlement | nativeDirectFTRecipientTerminal.go | The one selected original recipient supplies its evaluated local HeaderTimeContext for the actual allocation and credit/result recheck; exact source-era funding is independent of current policy time. No new clock or admission. |
| Native original recipient application | nativeRecipientApplication.go | Uses the same classified destination original evaluated header inside its original rollback, checking the exact local current CEB/dependency binding and typed F07 factors before and after the native effect. No source clock substitution, new policy owner, fee or positive admission. |
| Native direct FT source completion | nativeDirectFTSourceCompletion.go | The original source terminal owner uses the evaluated current source header coordinates to recheck the actual importer's active consuming block and compare the retained source receipt; truthful original return does not re-evaluate positive holder eligibility. |
| Reserved native initial supply name | nativeInitialSupplyIngress.go | Uses the existing SetupShard-bound HeaderTimeSource only to distinguish a genuine before-enforcement refusal from a generic invocation refusal; no permission, new clock or native effect. |
| Native continuing position reader | nativeDirectPositionContext.go | The classified original local reader joins the evaluated header to the actual current CEB, applied plane and selected native predecessor; no caller clock or independent position-root selection. Independent P4 resources remain required. |
| Native initial SETUP supply | nativeInitialSupplyOwner.go | The original native supply owner resolves the Setup owner's evaluated header and coordinates for the existing activation gate; its verified initial supply interface consumes the same HeaderTimeContext, not a caller or alternate clock. |
| Native first-SETUP P05 structural interval | nativeInitialSupplyPhysical.go | Decodes the exact existing P05 validity fields into HeaderMilliseconds only; it consumes no clock and cannot establish currentness. The unchanged native initial supply owner and independent current-policy/certificate verifiers evaluate the intervals against the actual typed header. |
| Native initial supply current authority | nativeSupplyCurrentPolicy.go | Borrows the original native SETUP HeaderTimeContext and the exact installed F07 current CEB/dependency/activation predecessor reader to bind PA/SA data; the independent P05 applicable policy and plane remain mandatory. No independent clock, new authority or physical ingress. |
| Native initial supply P3 action policy (detached) | nativeInitialSupplyActionPolicy.go | Borrows the original native SETUP HeaderTimeContext only to pass it to the installed current CEB, applied-plane, B3/F07/C-N3 readers and the competent selection owner; reads no time itself. No independent clock, new authority, physical ingress or installation (entry-252 hold). |
| Native supply emergency factor | nativeSupplyEmergency.go | The original source-shard F07 evaluated HeaderTimeContext and current CEB/plane binding select only the original local FINAL emergency replica at the authenticated execution parent. The existing replica authority verifies retained canonical evidence; no new clock, authority, proof payload or positive default. |
| Native retained supply and position predecessor | nativeSupplyRetainedState.go | Uses the original evaluated header and the same authenticated selected native parent for both existing setup records; exact parent and root rechecked. No separate clock, state producer or terminal-history inference. |
| Scoped re-admission (SP2-31) | scopedReadmission.go | Checks the exact current evaluated context, predecessor history and authority/coapproval on admission or withdrawal; no independent time sample. |
| Native lifecycle receipts (SP2-80) | nativeLifecycleReceipt.go | Receipt accounting under the verified original lease, with the native evaluated context; not an alternative admission clock. |
| Privileged stages (SP2-30) | privilegedStageCurrent.go | The consuming stage binds the exact evaluated native operation, independently selected canonical result and governing action; no submitted proof selects the execution context. |
| Setup/phase | phaseDrivers.go, setupDrivers.go, setupInitialization.go, setupLifecycle.go, setupOperations.go, setupShard.go, setupCurrentHost.go, setupTransitionHost.go | Native owner-bound current operation and readiness/phase bindings; no expiry substitutes for missing final ACK. |
| Native setup inception | setupNativeInception.go | The existing setup lease passes its evaluated `HeaderTimeContext` to the installed inception-evidence owner (`setupNativeInception.go:14,88`). It supplies no second clock, policy value or default evidence owner. |
| Native D01 enrollment and currentization | d01HolderEnrollment.go | The D01 enrollment producer takes the existing HeaderTimeSource and observes the leased evaluated HeaderTimeContext (L43–90); the local dependency gate uses that producer's context (L358–366). D01 evidence alone is not execution permission (L354–357). |

## Native historical identity, not a current clock

The following exact coordinate reads verify an authenticated historical
header's round/epoch or genesis identity; they do not establish current
certificate, policy or F06 time:

- canonicalResult.go, nativeTransactionProjection.go, nativeResultCarrier.go,
  nativeBootstrapIntentOutcome.go, nativeMetaResultObservation.go: canonical
  S/H/M/B result/projection/observation evidence (SP2-22).
- nativeRecipientOriginal.go: the recipient's native current B selects the
  canonical source S/H/M relationship and exact incoming original; S's
  authenticated historical epoch selects the native account proof codec.
  This is not current eligibility, expiry or an additional consensus clock.
- nativeRecipientHeldTrie.go: already-held native source nodes are traversed
  at the original membership's authenticated S root using S's historical
  epoch for the native fresh-leaf key and proof rules. The original importer
  still verifies every protected item at that root. This neither supplies
  current eligibility/time nor enters an independent execution clock.
- registrationAckSelection.go: read-only final metachain registration selector binds
  the native header and stored execution-result epoch/round to the native final
  root for its own classified meta or shard owner. The existing activation check is applied to this native coordinate; it
  does not provide policy time, an executing B or an ACK witness.
- registrationAckRetention.go: the RegistrationAckWitnessService retains the
  decoded historical header/proof epoch and executed-header epoch for source
  records (L159–167, L193–205, L238–242), not current policy time.
- registrationAckSourceRetention.go: authenticates actual selected historical source
  header/result identity and its original epoch/round, including early bounded
  source and H/M retention. It does not select policy time or prove the full R1
  link; the original consumer independently verifies canonical evidence.
- registrationAckShardApplication.go: the original native shard execution
  owner binds the first applied LEG to its exact authenticated source header
  and committed root; original activation, proof-codec epoch and settled result
  epoch/round checks concern that retained source, not current policy time.
  A pre-settlement hold is not canonicality or positive ACK evidence.
- registrationAckShardTerminal.go: the owning shard's terminal observation
  binds the actual selected shard header and authenticated metachain result;
  the historical source epoch selects the native account-proof codec. It
  does not establish current policy time or release a reference without the
  original canonical and currentness checks.
- factory/processing/drwaRegistrationAckFinalizedHistory.go: the local
  retention owner verifies an already-held native registration origin along
  the actual current finalized shard path, comparing original epoch/nonce/root
  against persisted native execution results. This is a settled-history
  observation, not current policy time, INITIAL applicability or ACK evidence.
- sourceReceipt.go: native historical receipt coordinates from the authenticated header.
- deploymentIdentity.go, initialProgrammeGenesis.go,
  factory/processing/drwaNetworkIdentityStartup.go: exact genesis/identity.
- factory/processing/drwaNativeAcceptedHistory.go: exact accepted native genesis,
  canonical selected-header continuity and committed historical execution-root
  identity; historical header coordinates do not supply current policy time.
- factory/processing/drwaNativeWindowInstall.go: the recovered pruning origin
  and retained legacy pins are checked against the epoch in their exact decoded
  native header (`:123,154,164`) before records can be served or released.
  These are historical retention coordinates, never current validity time.
- factory/processing/drwaOriginalGenerationCapture.go and
  drwaOriginalGenerationProvenance.go: original generated genesis headers and
  retained provenance are checked against the selected genesis epoch/round
  (`:69–70` and `:305–306`). They establish identity, not a live time source.
- factory/processing/drwaPersistedAcceptedHistory.go: the recovered genesis
  placeholder and selected ancestor/result use their original epoch/round
  (`:36,126`) for authenticated native history and writer coordinates; they
  do not determine current eligibility or replace the evaluated header.
- finalityImport.go: captures executing block epoch; `ExecutingBlock` checks
  current execution identity/hash and fails closed after EndBlock. The OP02
  qualification-only private capture uses this same native parent owner and
  selected header activation coordinates before INITIAL, without installing
  a second time source or changing ordinary BeginBlock.
- headertime/evaluatedHeaderTime.go: the sole typed coordinate producer.

The native executing-block owner is consumed by adminEffectOrigin.go,
burnForAllReadiness.go, carrierFunding.go, convergenceCanonicalHost.go,
dependencyRetention.go, emergencyHistory.go, emergencyReplication.go,
nativeLifecycleReceiptEvidence.go, registrationAckShardApplication.go,
registrationEffectsOwner.go,
setupAdminMutationFence.go, sourceReceipt.go and supplyEvidence.go.
Additionally, adminEffectHistory.go: AdminEffects.initializeHistory obtains
  the executing-block epoch for the initial retained history budget charge (L43–57).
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
| directHolderNativeOwner.go | Existing native original owner reads the current header context from its shard setup source, requires its enforcement coordinates and reuses that context for the installed holder policy and continuing position owner. |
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

## SP2-22 native registration current-anchor retention

`factory/processing/drwaRegistrationAckAnchorRetention.go` compares the
verified native header's epoch and round to the exact standalone native
execution-result record and the metachain's finalized nonce/root. It uses the
same current settled tuple and no validity-window clock. The native journal
owns only this current anchor; replacing it does not release any LEG or
other retention consumer.


## Round 22 composition additions (integration owner review)

Four additional typed consumers; the exact-set census and independent
single-clock rule remain unchanged. No new current-time source is introduced.

| File | Owning commit / lane | Reviewed time binding |
|---|---|---|
| process/drwa/administrativeTransferHosts.go | 7dd98ec51f5e04be69a37158a023011567f0aa64 (R57, SP2-53) | L22, L67–73 forwards and copies the class lifetime bound; L163–169 and L196–227 decode and compare retained typed interval/arm coordinates only. These are not a current clock; current source-grant evaluation remains with the original source owner. |
| process/drwa/administrativeTransferSourceObservation.go | 7dd98ec51f5e04be69a37158a023011567f0aa64 (R57, SP2-53) | L10, L20 and L36–40 use the existing GAS HeaderTimeContext, executeWithHeaderTime and the GAS lease (governedActionRecords.go L257–263); retained interval comparison at L29 is not a second validity clock. |
| process/drwa/holderDecisionCarrierHandoff.go | 0b22a09c89e8577b928a635e13baed046053483b (R41, SP2-41/42/43) | L21, L63–70 read the original destination Setup.source.EvaluatedHeaderTimeContext and pass that same context to the carrier and local reader; L85–90 reads its header identity. No independent sampling. |
| process/drwa/requalificationNativeHost.go | c79c486ff63f25f04b44c6e969703cef5eb3529c (R41, SP2-52) | L13 declares the typed verifier; L40–54 and L106–111 compose it with the same current lifecycle owner. requalificationRecords.go L260–263, L727–740, L750 and L907–910 pass the existing evaluated context under the current owner, not a new clock. |


After merging R57 owner entry 250 (b638038aafd5a8a7f976f9ccd817940ec4b3bc3a,
SP2-56), the exact census exposes one additional typed file:

| File | Owning commit / lane | Reviewed time binding |
|---|---|---|
| process/drwa/rootR04Methods.go | b638038aafd5a8a7f976f9ccd817940ec4b3bc3a (R57, SP2-56) | L19–47 maps typed interval fields into the detached GAS envelope; it is not a current-time or admission decision. L228–232 delegates to newGovernedActionWindow, whose governedActionTime.go L23–36 reads only the evaluated metachain HeaderTimeContext. No independent clock, value default or installed native admission. |

### SP2-61/64 reconciliation consumer addition

| File | Owning commit / lane | Reviewed time binding |
|---|---|---|
| process/drwa/reconciliationReadback.go | 8a27fe31973e0dcfb5bad9b129da0780bd5e03a7 (R50, SP2-61/64) | L49–51 passes the operation's typed HeaderTimeContext to the authoritative requirement and canonical subject observation readers. L64–97 checks the same already-issued context through withHeaderTime and reads only context.Milliseconds() at L87; compares inclusive owning record validity and admitted bound. No wall clock, new timestamp, or installed positive writer. |

### SP2-61/64 terminal position D4 receiving writer

| File | Owning lane | Reviewed time binding |
|---|---|---|
| process/drwa/terminalReconciliationWriter.go | R50, SP2-61/64 | The private native position reconciliation stage requires the original store's HeaderTimeSource, uses withHeaderTime for the original operation context, reads only that context's HeaderIdentity and Milliseconds, and passes the same context to the independent current writer and certificate source. It does not sample wall time, create an independent header, or install positive admission. |
| process/drwa/terminalRetirementCommit.go | R50 SP2-61 | Private terminal commit uses original GAS HeaderTimeSource with withHeaderTime, governedTimeAt and the original lease. No independent clock, no factory installation. |
| process/drwa/terminalAttestationWriter.go | R50 SP2-61 | Private scoped attestation stage uses the original HeaderTimeSource via withHeaderTime, HeaderIdentity, Milliseconds and the same evaluated context lease. No wall clock or installed runtime route. |
| process/drwa/terminalAttestationCanonicalRead.go | R50 SP2-61 | ExecutingBlock selects the already-owned consuming metachain block identity for the existing R1 context; it never reads a timestamp, compares validity, or introduces a second time source. Classified as executing block identity only. |
| process/drwa/terminalReconciliationFinal.go | R50 SP2-61/64 | Decodes persisted independent reconciliation validity endpoints into HeaderMilliseconds, checks ordering only, and reads the existing native final head. Does not obtain or evaluate current time; readReconciliation retains the sole evaluated-header validity comparison. |

### Round 33 reviewed typed consumers

| File | Reviewed producer / assembled commit | Time binding |
|---|---|---|
| process/drwa/d01NativeCurrentization.go | 19bfcd079d + e55b4fe9b6 (SP2-22 T5 prerequisite; 20c6b40b25) | L36–49 and L58 validate and pass the original admitted HeaderTimeContext to the existing owner; L82–93 and L98–116 retain that context for prior-root verification, independent currentization and recheck. No independent clock. |
| process/drwa/networkPlaneRepairObservation.go | c7c459d58d (SP2-58; 5f48dc08aa) | L78, L92, L106 and L122–124 pass the existing FinalityImport HeaderTimeContext to the native INITIAL history and profile readers. No new current-time evaluation or repair-readiness credit. |
| process/drwa/scopedReadmissionBody.go | 5e43122098 (SP2-31; cc2c781b39) | L36 and L78 decode retained validity endpoints into HeaderMilliseconds; the versioned and legacy body decoders do not evaluate current time or prove standing. |
| process/drwa/scopedReadmissionNative.go | 6df9eadbaa, dc3a207812 (SP2-31; 97c63eb58c, 2b04783385) | L71–83 pass the caller's context to the existing authority-purpose head reader; L88–101 refuse the unavailable competent appointment and canonical history. No additional source or current-time evaluation. |
| process/drwa/d01OwnedFinality.go | b2d5254e45 (SP2-27; assembled c7c1c21ac3), carried refinements 64be59c75a, 95f4c6110e, 7a84cf4e3a | Historical coordinates: L40–49 uses the existing importer's executing block and header epoch/round for its activation callback. Typed context: L74–105 forwards the original HeaderTimeContext; L122–154 validates it, binds its header identity to the importer shard, and leases the same context through staging (L203–209). No independent clock or installed native D01 class; the existing hold remains. |
| process/drwa/nativeInitialSupplyResources.go | 628057bca1 (SP2-49; assembled cdf2c43519) | L21 declares the typed independent active-profile digest reader. L61–74 checks the existing setup source's evaluated HeaderTimeContext identity and execution shard; L77–98 checks that same context before and after the independent profile read at L93. No independent clock or automatic resource-owner attachment. |
| process/drwa/syntheticControllerNativeCorrespondence.go | 8ed38d5e68 (SP2-48; assembled 9a866d7e90; R38 review r38-review-fresh19-8ed38d5e68-20261210/VERDICT.tsv:7) | L13–24 receives the supplied HeaderTimeContext and uses governedTimeAt for the view’s supply-origin shard, requiring equality with the independently supplied assessment coordinate. Read-only correspondence; no independent clock, installed caller, or authorization. |

### Round 37 census reconciliation

The following existing files in the exact-set test also require explicit
inventory entries. Typed data and historical or executing-block identity
are distinguished from the evaluated-header current-time source. These
entries classify source use only, not native authority or qualification.

| File | Census category | Time binding at round 37 |
|---|---|---|
| factory/processing/drwaFinalityImport.go | Typed | L49 declares the typed INITIAL active-profile callback; L450–462 installs the existing shard/meta header source for profile parameters. No separate clock. |
| factory/processing/drwaGenesisEpochRestartState.go | Historical | `verifyGenesisEpochBootstrapState` compares the stored genesis header epoch with the captured genesis identity at L382. It verifies restart identity, without evaluating current time or introducing a clock. The design-stage restart path has no production caller. |
| factory/processing/drwaInitialActiveProfile.go | Typed | L39–53 binds the original reader; L58–70 forwards the supplied header context and rechecks construction validity after the read. No independent sampling. |
| process/drwa/activeProfileParams.go | Typed | L28, L66–89 expose typed configured durations, not current time. L112–157 reads the verified digest under the original evaluated context and rechecks the same source; L164–179 binds the original matching accounts owner. |
| process/drwa/claimAttributionContinuity.go | Typed data | L13 and L33–63 retain the original lot acquisition coordinate across attribution corrections. No proof of currentness, independent clock or authority. |
| process/drwa/d01EnrollmentAssessment.go | Typed | L30, L42 and L88–184 pass the borrowed evaluated context to independent assessment and currentization readers through the original dependency owner and validate its binding. Typed scope alone establishes neither appointment nor currentization. |
| process/drwa/nativeInitialActiveProfile.go | Typed | L36–39 and L58–118 use the original INITIAL proof with the supplied evaluated context, then recheck the same native selection. The OP02 qualified handoff retains that callback type here. No independent clock or replacement for unavailable native history. |
| process/drwa/nativeInitialShardHistory.go | Typed, historical, executing | L55–76 and L85–155 bind the supplied evaluated context and the executing-block identity; L219 and L259 compare retained header coordinates. This is the non-admitting history data half (L79–84), not current policy time or the missing SP2-22 canonical observation. |
| process/drwa/registrySettlement.go | Historical coordinate census | L275–288 uses the existing importer's header epoch/round in its activation check. No independent validity-window time. |
| process/drwa/rootNativeCommittedHistory.go | Typed | `selectedParent` reads the installed `HeaderTimeSource` and binds the selected native parent to the evaluated context before committed-history reads. The selected key and lineage are separate inputs; this reader creates no clock or current-policy time. |
| process/drwa/rootNativeFenceReader.go | Typed | L56–83 binds the supplied evaluated context to the original prior-state reader and rechecks that read. It supplies neither another clock nor independent root-history evidence. |
| process/drwa/syntheticFirstSupplyProgramme.go | Typed | L55–117 uses the supplied evaluated context for its assessment and recheck. The assessment consumes separately supplied evidence; verification retains its refusal, not an issuance authorization. |
| process/drwa/syntheticHolderNativePolicy.go | Typed | L115–143 consumes selected scope and passes the same context to the independent enrollment owner; L150–177 compares the original admission source's live context with the supplied context. L180–188 retain the existing refusals. No new clock or writer authority. |
| process/drwa/syntheticHoldingsAssessment.go | Typed data | L20–29, L35–40 and L74–81 compare supplied assessment and original acquisition coordinates. Neither the detached assessment nor age result establishes canonical history or authorization. |
| process/drwa/syntheticInitialSupplyActionSelection.go | Typed | L19 and L60–83 use the borrowed governed context for selection and recheck; L132–151 compares the supplied ownership observation to that header identity. No independent time source or new supplier/admission. |
| process/drwa/syntheticSupplyReconciliation.go | Typed data | L36–53, L65–71, L100–119 and L129–162 compare supplied payment, as-of and validity coordinates in detached assessments. Comparison does not authenticate external observations, prove non-submission, or execute settlement. |

### Round 41 census additions

| File | Census category | Time binding at `8d4d15c899` |
|---|---|---|
| process/drwa/scopedReadmissionHistory.go | Typed, executing | L81–104 borrows the evaluated metachain context for identity and execution nonce. L160–168 checks the native importer's executing block against that identity before selecting the retained withdrawal result. |
| factory/processing/drwaD01SelectedHistory.go | Typed, historical | L19–39 binds the evaluated shard context and checks its predecessor's epoch and round. L55–61 rechecks that context. L103–112 uses each retained parent's epoch and round for its historical activation lookup. |
| process/drwa/d01CanonicalOrigin.go | Typed | L46–63 and L72–105 pass the evaluated context to the selected-state reader, the independent replica verifier and the retained-currentization recheck. Canonical observations and replica evidence remain distinct from the supplied time context. |

### Round 42 census additions

| File | Census category | Time binding at `59882184c249` |
|---|---|---|
| process/drwa/d01EnrollmentDependencyManifest.go | Typed | L141–148 binds the supplied evaluated context to the consumer's header and shard. L183–238 passes the same context to the assessment, INITIAL and interpretation readers and rechecks it before returning. L249–261 binds the same context for the replica prior-state check. |
| process/drwa/d01EnrollmentReplicaContext.go | Executing | L68–76 takes the original importer's executing-block identity and header for the proof's consumer. L81–101 uses that identity for the metachain R1 read or the shard's direct result read. The identity supplies no policy timestamp. |
| process/drwa/canonicalMetaShardResult.go | Historical | L35–55 and L65–85 use the shard consumer's and metachain witness headers' epoch and round for proof bounds and native activation checks. These are header coordinates used in proof verification. |

### Round 47 holder resource attachment

| File | Census category | Time binding at `ab5483c4183` |
|---|---|---|
| process/drwa/holderNativeOriginalResources.go | Typed | L61–79 compares the supplied `HeaderTimeContext` to the original holder admission's evaluated source by identity and checks its execution shard before reading the native tariff or payer. L82–156 use that same context for the exact quote and both reserves. There is no second clock or independent current-time source; absent or foreign context refuses before charge. |

### Round 48 reviewed-unit preview census

The SP2-24 AST inventory on the composed preview adds the following source
consumers. The entries classify the binding actually read by each file; they
do not admit an authentic P7 source or create a new clock. The exact composed
tree and this classification still require the Round 48 checks and independent
requalification.

| Files | Census category | Binding |
|---|---|---|
| `drwaSelectedMetaReplay.go`, `drwaSelectedMetaResume.go`, `nativeSelectedMetaContext.go`, `nativeInitialShardCursor.go` | Historical coordinates | The selected predecessor replay reads epoch and round from authenticated native headers and compares them to its persisted cursor. The selected context passes that header identity to the existing native source; it does not sample current time. |
| `drwaHolderOriginalHistory.go`, `holderNativeHistoricalData.go`, `holderNativeOriginalResources.go` | Typed | The native holder source receives the evaluated `HeaderTimeContext` from the original factory/import owner and passes the same context to history, current promotion and resource checks. |
| `d01CompactCurrentization.go`, `d01EnrollmentReplicaContext.go`, `d01S04CanonicalSource.go`, `d01S04Destination.go`, `d01S04MetaFinalProof.go` | Typed; executing block where selected | The D01/S04 readers and writer share the supplied evaluated context. Replica and canonical-source checks obtain the consuming identity from the installed native importer's `ExecutingBlock`; that identity is a proof coordinate, not a timestamp source. |

### Round 47 D01 compact currentization

| File | Census category | Time binding |
|---|---|---|
| process/drwa/d01CompactCurrentization.go | Typed, executing | `verifyCompactReplica` receives the original shard's `HeaderTimeContext`, uses its header identity for the authenticated parent and executing-block comparison, and rederives the retained D01 enrollment and phase proof in that same context. It does not read a new time source or infer currentness from the compact reference. |
| process/drwa/d01S04CanonicalSource.go | Typed, executing | `VerifyD01CanonicalReplica` borrows the original shard's evaluated `HeaderTimeContext` through the installed D01 producer and compares its header identity with the native block owner's `ExecutingBlock` before reading either S04 witness. A second `ExecutingBlock` read supplies the same consumer identity for the phase witness. Neither read samples current time or creates another time source. |
| process/drwa/d01S04Destination.go | Typed | The protected destination carrier obtains the original D01 producer's `EvaluatedHeaderTimeContext`, verifies that same context before decoding or applying the carrier, and passes it into the local metachain-final proof and dependency checks within one native journal. It does not select a second clock or accept a carrier timestamp. |
| process/drwa/d01S04MetaFinalProof.go | Typed | The destination proof reader receives the same `HeaderTimeContext`, verifies it with the installed producer before and after the read, and supplies it to the native evidence resolver. The resolver's proof bytes cannot choose the evaluated time or header. |
| `nativeDirectFTRecipientRefund.go`, `nativeDirectFTRecipientResources.go`, `nativeDirectFTRefundCompletionHost.go`, `nativeDirectFTRefundPosition.go`, `nativeDirectFTSourceCarrierOwner.go`, `nativeDirectFTSuccessCompletionHost.go`, `nativeDirectFTPaidIndexCanonical.go`, `paidTerminalReconciliation.go` | Typed; executing block for the paid index | The protected direct-transfer stages pass the original route's evaluated context through source, recipient, refund and terminal checks. `ExecutionCoordinates` comes from that context; the paid-index canonical reader uses the native importer's `ExecutingBlock` for the selected consumer. |
| `nativePrivateProducerFactory.go`, `rootNativeSelectedSource.go` | Typed | The private C7 producer receives the existing `HeaderTimeSource` from factory construction. The C8 selected-source reader receives the evaluated `HeaderTimeContext`; neither constructs a second clock. |
| `carrierEmergencyReserve.go`, `emergencyReplicaHistory.go` | Executing block | Emergency reserve and replica history ask the installed native block owner for the executing identity and epoch. They do not derive policy time from wall clock. |

### Round 51 A2-010 current C7 reader

| File | Census category | Time binding |
|---|---|---|
| factory/processing/drwaC7CurrentPhaseVerifier.go | Typed | `c7NativeSetupCurrentReader` forwards the installed `HeaderTimeSource` to the native current-phase reader. The current phase's header identity and milliseconds are checked by the separately appointed custody-status verifier; the factory does not sample a clock. Without a phase-bound appointment and current status source, the production selector refuses. |
| process/drwa/nativeC7CurrentPhase.go | Typed | `ReadNativeC7CurrentPhase` uses the supplied native `HeaderTimeSource` with the registered token, current CEB and complete roster. Its evaluated context is verified against the same accounts before and after the read. The source neither selects an appointment nor independently samples time. |

### Lane J per-block INITIAL checkpoint extension

| File | Census category | Time binding |
|---|---|---|
| process/drwa/nativeInitialCheckpointExtension.go | Typed, executing | `BindNativeInitialCheckpointExtension` (L57–69) accepts only the factory's existing `HeaderTimeSource`, the same one passed to `BindNativeActiveProfileParams` (factory/processing/drwaFinalityImport.go:698–703 shard, 713–718 meta), and requires its accounts adapter to be the importer's own. `ExtendNativeInitialCheckpoints` (L34–52) reads that source's `EvaluatedHeaderTimeContext` and compares its header identity and shard with the native block owner's `ExecutingBlock` before use; L73–79 pass the same context to the existing INITIAL candidate and plane verification. It samples no clock and reads no header coordinate of its own; its result is node-local bookkeeping that never reaches the block (process/block/drwaFinalityImport.go:23–31). |
| process/drwa/finalityImport.go | Typed (field only), historical | L186 declares the importer's `extensionTime HeaderTimeSource` field, set only by `BindNativeInitialCheckpointExtension` above and read only by `evaluatedHeaderTimeSource`. The field stores the factory-handed source; it reads no time. Its historical-coordinate use (executing block epoch, `ExecutingBlock`) is unchanged and listed under native historical identity. |

### Time reads outside the core census directories (Round 54)

`TestQualF2SP224TimeConsumerInventory` reads only `process/drwa` and the
drwa-prefixed `factory/processing` files. `TestQualClaudeSP224TimeReadsOutsideCoreCensus`
reads every other non-test Go file, whatever its build tags: typed and
executing-block uses in any file, and historical, stored-epoch, wall-clock
and hook-clock reads in every DRWA-owned file. Its sets are exact. None of
these files supplies policy validity or freshness time; the evaluated
`HeaderTimeContext` from the native hook remains the only source.

| File | Census category | Binding |
|---|---|---|
| `process/smartContract/hooks/evaluatedHeaderTime.go` | Typed, hook clock, historical | The sole producer adapter. `currentTimeStampMsLocked` is the native `GetHeaderTimestamps` read of the installed header under the header mutex; `BeginDRWAHeaderEvaluationForHeader` freezes the candidate epoch/round for the activation predicate; `validateLocked` rechecks V3, Supernova epoch, identity and milliseconds. Guarded by `TestQualSP224OneClockAndOneTimeSourceInProductCode`. |
| `factory/processing/qualOP02ColdRead.go` | Typed | Built only with tag `drwa_op02_qualification`. `op02ColdRead` takes the source from `drwaHeaderTimeSource` and its `EvaluatedHeaderTimeContext`, and `op02ColdInitialProfile` passes that same context to the INITIAL profile reader. No other clock. |
| `process/smartContract/hooks/drwaBuiltInAdmission.go` | Historical (activation coordinate) | `drwaEnforcedNow` reads the installed header's epoch and round for the enforcement activation predicate only. No validity or freshness decision. The no-header case is entry 11 D-2, still open. |
| `process/block/drwaFinalityImport.go` | Historical | Compares the stored execution result's header epoch, nonce and round with the native header read by hash before pinning the retention window. Identity check, not current time. |
| `epochStart/bootstrap/drwaReplayHistoryStorage.go` | Historical | Retained snapshot header round is the storage key for replay records; epoch and nonce appear only in error text. |
| `epochStart/bootstrap/drwaShardHistory.go` | Historical, stored epoch | Bootstrap validator-set history walks epoch-start metablocks by epoch and pairs them with the stored nodes-config epoch. Not policy time. |
| `sharding/nodesCoordinator/drwaEpochReadiness.go` | Stored epoch | `InstallDRWABootstrapSets` and `InstallDRWABootstrapReplaySets` compare the stored registry epoch with the selected bootstrap epoch. Not policy time. |
| `node/drwaOriginalStartup_linux.go` | Wall clock | Local process start: the bounded wait for the original role grant (`ReleaseWait`, refuses on expiry) and the D16 qualification observation instant. No consensus state or DRWA policy decision. |
| `node/drwaOriginalStartup.go` | Wall clock | D16 qualification diagnostic sample instant only. |
| `node/drwaD16Receipt_linux.go` | Wall clock | Socket write deadline for the D16 qualification receipt. Local I/O only. |

DRWA lines added to upstream files are not separable by file and are not in
this test. Against upstream `5123176d1fa`, the added lines that read a
coordinate or clock are in `epochStart/bootstrap/syncValidatorStatus.go`,
`factory/processing/qualOP02Cold{Command,Native,Selection,Store}.go`,
`node/nodeRunner.go`, `process/block/baseProcess.go`,
`process/replayBackfill.go`,
`sharding/nodesCoordinator/indexHashedNodesCoordinatorRegistry.go`,
`state/accountsDB.go`, `update/sync/syncEpochStartShardHeaders.go` and
`update/sync/syncHeadersByHash.go`. Each is a header or stored epoch/round
used for storage, proof or validator-set lookup, or (in `nodeRunner.go`) the
D16 qualification observation instant. None is policy validity time.
