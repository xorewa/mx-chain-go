# SP2-64 experimental artifact binding — component, not a freeze

Basis: tracker SP2-64 (Plan L507; Part A F.2 L11048), A1234–1250,
A2673–2687, A3937–3974, A5297–5330, A7059–7126 (AR-28), and decisions
50 D-3, 57, 181, 204, 244, 253–258. The starting Node is
`9f64602a683b44b11bfcdbc846d9a1de78ad6ebc`. This is a native-component and
source-mapping artifact, not an admission matrix, production format,
deployment profile, assignment or release. Entry 204 remains positive-closed.

## Exact existing certificate form and source-to-consumer mapping

The experimental certificate body is the existing native Batch frame of tag
and sixteen fields; `certificateContract.go` owns the canonical decode,
encode and digest. The following table describes existing fields, not new
bytes. All byte comparisons are exact, not display aliases; all unsigned
64-bit integers are the existing big-endian encoding. No new nonce source or
limit is selected by this map.

| Field(s) | Logical type / domain | Authoritative origin and authenticated retrieval | Direct consumer / equality |
|---|---|---|---|
| network | bytes, network domain | post-genesis network-domain owner, retained native scope and CEB mapping | verifyCertificate compares the reconstructed canonical body |
| operation, version | bytes, u64, experimental format | owning operation's fixed decoder and supported version | verifyCertificate; not a dispatch authorization |
| purpose, scope | bytes, bytes | exact owner-selected operation purpose and authenticated enrollment/CEB scope | verifyCertificate decodes; scopedAuthorityCertificate constructs the separate expected signed preimage; no cross-purpose substitution |
| subjects | ordered list of nonempty bytes | actual owning effect/subject and locus (token/holder/issuer as applicable) | verifyCertificate, canonical Batch encoding |
| kind, payload | bytes, digest | owning action/effect body and exact committed digest | verifyCertificate, supplyActionCertificateBody, transferAuthorizationBody, verifyReadmissionProof |
| setID, setVersion, setHash | bytes, u64, digest | currently CEB-pinned programme set or exact current technical-root lineage for that class; publishing a successor is not CEB currentization | verifyCertificate decodes; scopedAuthorityCertificate constructs; exact equality to independently resolved set, not certificate keys |
| predecessorVersion, predecessor | u64, bytes | authoritative immutable set lineage (owner 64: version zero valid, absent predecessor distinct) | encodeCertificateBody, verifyCertificate; predecessor hash and version must both match |
| notBefore, until | u64 header milliseconds, inclusive | certificate's signed interval constrained by the owning admitted finite class schedule and the evaluating header | certificateWindow, verifyCertificate; not GAS start/projection or F06 timing |
| nonce | bytes; class-specific | actual owning record: native supply action counter, transfer authorization counter, holder predecessor version under 181; other class-specific sources require demonstrated binding under 57 | supplyActionCertificateBody, transferAuthorizationBody, scopedAuthorityCertificate; exact state-owned value and journal-atomic consumption, not global roster version default |

**Current consumer inventory and gap:** the production functions directly
using `verifyCertificate` are `verifySupplyActionCertificates`
(supplyVerifiedOperation.go), `verifyTransferAuthorization`
(transferAuthorization.go), and `(*scopedAdmissionRecords).verifyReadmissionProof`
(scopedReadmission.go). The separately scoped authority construction is
`scopedAuthorityCertificate` in authorityConstitution.go; it uses exact
operation-state and authority-view binding. This function is an encoder/reconstructor, **not a reader of presented certificate fields**. Its digest consumer is
`verifyScopedAuthorityAtPlane`, reached by the exact scoped admission, withdrawal, enrolment, setup, activation, emergency and holder authority paths enumerated in the machine-readable map. The latter registry currently
registers the CDA/FCA holder predecessor case only. The legacy admission
withdrawal record source `committedAdmissionDecisionVersion` exists, but is
not yet consumed by `scopedWithdrawalMandate.Verify` and the native
`withdrawalAuthorityView.ReadScopedAuthority`; owner 57.2's conditional
direction is still not compliance. Versioned readmission's
`verifyReadmissionProof` likewise has no nonce field. Its owning
`readmissionNext` authenticates generation and ordinal, but those are not
automatically a selected certificate nonce encoding. Route these exact
owning interfaces through SP2-31/R24 and SP2-27; SP2-78/64 retains common
certificate contract and qualification. Do not change the current
certificate bytes, replay semantics or production admission by assumption.

The other encoded-body reader is `decodeFirstSupplyCertificate` (nativeInitialSupplyPhysical.go),
through `decodeFirstSupplyPhysical` and `NativeDirectHolderOwner.executeInitialSetupSupply` / `ExecuteOriginal`.
The existing supply verification path also reaches that owner through
`executeVerifiedSupply` and `executeProgrammeSupply`. The direct transfer
authorization and versioned-readmission helpers have no installed production
caller in this revision; the map explicitly distinguishes these helpers
and the scoped-body reconstruction path. `certificateDigest` consumes the
canonical body bytes, not an alternate representation.

No production schema/version migration is selected: preserve experimental
bytes and the existing version-specific decoders. Retain exact body and
current/frozen authority lineage wherever pending effects, replay and
historical evidence reference them. No expiry-based deletion of live
obligations. Independent expected fixture IDs already exist in
`qual_sp278_certificate_test.go`:
`TestQualSP278IndependentlyExpectedCertificateFixtures`; the current lane
does not claim to regenerate or independently admit their cross-language
counterparts.

## Origin SupplyState and terminal evidence

| Field(s) | Logical type / domain | Authority / authenticated retrieval | Direct consumer / equality |
|---|---|---|---|
| token, CEB epoch/hash, action, closure, origin shard | existing SupplyEvidenceBinding | owning closure, exact current CEB, immutable origin from native token registry; read at native canonical origin result | supplyEvidence.go: binding.encode, SupplyEvidenceWriter.Attest, ReadVerifiedSupplyEvidence. No caller-selected closure |
| cumulative issued | nonnegative arbitrary precision, existing bounded native amount | the origin's exact initializedSupplyState.accounting.cumulativeIssued; Attest commits value with native record hash | ReadVerifiedSupplyEvidence, CumulativeIssued, ValidateCapEvidence/ValidateCap; cap restriction compares historical cumulative, not live |
| exact SupplyState hash | existing digest | committed origin record bytes hashed by the owning registration codec; proof read through canonicalResultReader, not a live remote read | ReadVerifiedSupplyEvidence returns detached hash together with the cumulative amount; readVerifiedOriginSupplyState requires exact raw record digest |
| liveSupply, nonce root, family, nextSupplyNonce | native record fields | immutable origin record, authenticated by the same canonical item hash and decoded by rootLeafRecords.decodeSupplyRecord | readVerifiedOriginSupplyState; exact token/origin/family/cumulative equality; no separate numeric assertion |
| per-shard attestation reference, native block/root, local recovery evidence | logical receiving record, existing native digests | exact canonical source/current CEB/action/closure and terminal semantics, configured execution roster plus metachain; P11 recovery attestation | readTerminalEvidence: zero count and EMPTY_ROOT, exact seal, admin completion and singleton; source verification remains required |
| native frozen position record / position hash and summed quantity | native initializedPositionState, existing native digest | each execution shard, preserve-and-close only; authenticated result under the same binding | readTerminalEvidence, accumulateTerminalShard; native root/quantity codec, aggregate equals live supply; no census of holders |
| terminal CEB and semantics hash | exact current CEB epoch/hash and immutable terminal semantics | governing retirement source and current lawful converged successor | source read checked again after complete readback; old generation cannot be reported as current |

SP2-78's existing stored evidence key/value form is unchanged. Historical
SP2-78 fixture: `TestQualSP278IndependentlyExpectedSupplyEvidenceFixture`.
Current lane receiving checks: `TestQualR50SP264SupplyReadback`,
`TestQualR50SP264SupplyReadbackData`,
`TestQualR50SP264OriginSupplyStateReadback`,
`TestQualR50SP261TerminalReadback`. The native component now stages an experimental terminal evidence record,
`RetiredDeny`, LRC `RETIRED`, GAS `EXECUTED` and the empty active set in
one original journal; membership is unchanged. The private retained GAS
reader requires their coexisting identity, activation commitment and
occupancy. The exact local terminal attestation material is written in
the original journal; an R1 adapter reads its body, executing block and
native state root from the original authenticated result host. Receipt
body and source root remain distinct (no circular root commitment).
Neither writer is installed in a factory or creates a seal permission.

`readCurrentLocalTerminalSupply` re-reads the original supply item and
same-store native current CEB, origin, LRC/activation and SupplyState.
A prior item is not current after a native supply change. A proof of prior
SupplyState or a local current match alone does not prove canonical preseal
freshness or exclusion of intervening writes. Preserve the original item, native record reference, current
binding and retained canonical result history through the owning operation's
retention obligation; no live-state replacement, inferred migration or
separate amount ledger.

## Optional D4 reconciliation (logical contract and private native position writer)

| Field(s) | Logical type / domain | Authoritative origin | Direct consumer / equality |
|---|---|---|---|
| token, subject key/hash, class, locus | bytes, exact native digest, registered class and shard | owning CEB-selected subject at the metachain, owning holder shard or immutable native supply origin as applicable | ReadReconciliationRequirement, ReadVerifiedReconciliation; readReconciliation compares exact subject and locus |
| CEB epoch/hash, applicability | u64, bytes, explicit bool from successful lookup | current canonical CEB and class mapping; no missing-as-optional fallback | readReconciliation; exact current owner binding |
| authority ID/version, comparator commitment | bytes, u64, digest | independent programme authority set and genuine separate authoritative comparator, canonical-final reconciliation record | readReconciliation; exact authority equality and authenticated observation source |
| disposition, validFrom/validUntil, finite bound | enum; typed header milliseconds, inclusive | canonical independent record and admitted CEB class bound, same evaluated HeaderTimeContext | readReconciliation; RECONCILED only when applicable; no fabricated record on authority loss |

The private position-subject writer stages the exact independent observation
through the existing pending/final owner in `WIND_DOWN`, under the original
rollback journal. Its key and body are the experimental form in the map;
the state-owned predecessor/version comes from the retained native final.
No new generic positive writer exception or installed ingress is added.
The actual authoritative subject/class, independent approval and canonical
promotion are mandatory owner interfaces. `readNativeTerminalReconciliationFinal`
reads only the exact native final head, not pending material, and by itself
establishes neither remote canonicality nor authority. The existing logical
readback accepts the exact authenticated original positive through its
own inclusive expiry during writer loss/replacement; historical issuer
effectivity must be supplied by the independent owning source when the
current writer differs. No new positive can be inferred from loss.
`TestQualR50SP261TerminalReconciliationWriterNative` covers native
stage/promotion, retained final and reopen with labelled class/authority
and canonical promotion premises; `TestQualR50SP261ReconciliationReadback`
and `TestQualR50SP261ReconciliationExistingPositiveContinuity` are labelled
interface continuity/restoration tests, not proof of actual authority recovery.
`TestQualR50SP261ReconciliationReadbackUnavailable` tests incomplete
observations. Retain pending dependent claims and exact subject/reconciliation
record history; migration, retention ranges and cross-language KATs remain
unadmitted.

## §14 family completeness and receiving owner

| Required family, A7063–7109 | This increment / existing source | Still owed to owning scope |
|---|---|---|
| wire | existing certificate Batch and native supply evidence readers; no changed encoding | SP2-25/30/44–47/50/53/78 affected actual route envelopes/protected SCR/result and full generated grammar |
| records | existing native SupplyState/PositionTrackingState and exact originating evidence commitment | SP2-61/64 actual canonical terminal/independent reconciliation owner installations and admitted schemas; SP2-22 canonical history, SP2-26 G3 keys/bitmap |
| authorities | existing certificate and scoped-set logical mapping | SP2-27 actual exact purpose/class/independence/withdrawal and authoritative nonce matrix; SP2-56 technical-root lineages; SP2-64 full artifact publication |
| operations | selected O1/terminal logical design, effect owner source inventories | SP2-38/68 exact enabled class registry and source-derived census, not a new permission |
| matrices | existing T01/T02, D4 receiving applicability | SP2-27/38/48/52/54/61 full class/role/lifecycle/plan tables; entry 244 O2/O3 held |
| public schemas | earlier F3 review-only metadata and R86 inventory (return b58f953870d3ac822444ac0257d953582a035e8f) | SP2-64 actual versioned registry/compatibility producer and SP2-65 public observation integration |
| gas | no new value | SP2-67/79 native measured work/funding, decision 254-R2 admission |
| fixtures | named existing Go known-answer vectors and lane readback tests | SP2-64/65 full independent vector coverage and cross-language artifact sets; component readbacks are not KATs |
| params | native record and certificate limits are supplied, no defaults | SP2-67 measured schedule and actual admission, including certificate class lifetime; owner 254-R2 |
| reachability | existing source inventory and SP2-24 exact time census | SP2-68 full source-generated and reviewed endpoint/effect disposition inventory |
| release/profile control | existing prior F3 schema/profile inventory and SP2-80 identity readback | SP2-58/59 actual effective mode/root/release/repair source, SP2-64 normative selected artifact material; entry 205 digests held |
| deployment threat model | no new adversarial execution or model acceptance | SP2-59/67/68 and coordinator-routed independent affected qualification plus actual deployment/trust/retention mapping |
| effective configuration | no factory install or new runtime profile | SP2-19/38/58 and actual competent selected material, loader/factory/role/configuration parity; positive-closed remains in effect |

This table identifies carries, not new tracker dependencies. Further
engineering cannot label a structural readback as a native producer. The
remaining joins must be the actual class/plan/funder/authority and canonical
subject producers, exact scoped nonce binding, terminal workflow trigger,
affected native qualification, and admitted normative artifacts. No unapproved values, generated keys, external
calls, runtime digest or production freeze follow from this page.

### Current supplemental machine-readable map

`drwa/normative/experimental/sp2-64-field-authority-map.json` retains the
54 field entries in four groups, and records the actual experimental
native terminal attestation, permanent terminal evidence and D4 position
body forms separately. The field map binds exact Git blobs and SHA-256
at its source revision; each field has explicit encoder/reader roles,
version/migration/retention disposition and evidence classification.
Only the existing independently expected SP2-78 certificate and supply
vectors are marked independent KAT references (with their existing JSON
and Python source blobs). Ordinary readback, native journal and continuity
tests are component evidence, not independently expected binary vectors.
Referenced tests are not claimed executed by the map: exact selected
normal/race result receipts are separate. All unresolved cross-language
and additional canonical-form KATs remain owed.

The supplemental map does not replace the historical T37 map13
(`qualification/models/T37_artifact_binding_map_13.json`, SHA-256
`0efb8de508fa516fda1f7b5c64a82079735a5430723755d1c5cfbcb58b115dde`),
which retains 28 experimental schema objects and its historical source
witnesses. No prior layout, encoding or fixture is replaced.

### Last-use and native terminal administration

`readTerminalAdminLastUse` binds the exact original action, CEB/closure,
immutable plan, step and capability to the independently authenticated
exhaustive remaining work. In burn-and-retire a required burn capability
also requires current canonical zero supply and exclusion of intervening
invalidating writes. Other role removals do not acquire a zero-supply
requirement; preserve-and-close has no new burn permission.

`readTerminalAdminACKSet` verifies the exact ordered native history slots,
retained terminal funding outcomes, absent OpenEffect, and the matching
canonical final item in each configured leg's own result. Its scope is one
completed role-removal step, not the whole plan. It requires the original
owning canonical plan and operation inputs, and a mandatory existing
canonical evidence reader. In both profiles the component test uses
native history/funding/removal and database reopen, with labelled
destination proof inputs; it does not claim actual regulated role
execution, exhaustive last-use proof, final per-shard admin-state or seal
admission. No additional retained history format was introduced.
