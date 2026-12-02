# SP2-47 — owner decisions at the ordered native batch boundary

Base node: `31deb9a3dab28731b0fd0502866709218603b78a`; SP2-46 dependency merged without interface changes. The SP2-35 position machinery in the base remains unchanged. The fixed scope is P15 (Plan L574, Part A L6341–6343, §§4.6–4.7, 5.5): an ordered mixed vector containing at most one regulated token identifier, potentially multiple nonces of that identifier, and native EGLD where the native flag permits it; atomic application, or one authenticated full refund. Ordinary transfers retain the existing native behavior. The qualification notes T10/C07, T25/P04, G23.09, G19.H and G24.H are part of the acceptance scope.

## Existing owners and gaps at the base

- `process/drwa/orderedBatchAccounting.go:36`: detached quantity grouping is diagnostic, not the exact ordered transfer identity or an atomic transfer/refund owner.
- `process/drwa/routeAdmission.go:42,111,118,154,249,270`: private guarded native operation, borrowed journal/position owner and native parse/check seam exist; no mixed regulated batch outcome join. `routePositionWrite.go:37,120`: preserve-position owner is single-token local only. `rootLeafRecords.go:42,47`: existing family/nonce verification and leaf identity.
- `process/drwa/nativeClassification.go:655`: ordinary public native dispatch and regulated refusal. `routeNativeGuard.go:11`, `rollbackContainment.go:135,177,228`: guarded dependency failures, borrowed journal and rollback owner.
- `process/drwa/nativeResultCarrier.go:18`: native carrier identity reader does not establish canonical consumption or value custody. SP2-46 `valueEffectCompletion.go:65,152`: retained source funding/completion and destination partition interfaces, not a new native transport.
- `process/drwa/qual_transition_multi_transfer_test.go:72`, `routeAdmission_test.go:475`: upstream native mixed transfer/debit/credit and guarded rollback tests existed, without regulated vector identity, complete authenticated outcome and refund composition.
- Pinned vm-common native parse/check seam `builtInFunctions/esdtTransferGate.go:25,113`; `multiESDTNFTTransfer.go:151,239,350,742`: sender/receiver order and native transfer semantics. The existing outgoing native multi carrier can have zero gas without a follow-on call; that fact is not proof of a funded regulated destination or return.

## Q1 — AR-28 exact ordered identity and release encoding

- A: freeze a release semantic commitment to order, typed native EGLD versus ESDT, identifier, nonce, approved family and exact quantity (positive for regulated amounts), from the single native parse, plus distinct authenticated full native transport bytes (including metadata). Bind both to the same effect and provenance. Freeze profile limits, canonical representations and rejection cases in Part B.
- B: an equivalent source-supported structured vector/commitment, with proof that no reordering, grouping, kind confusion, changed metadata, truncation or alternative encoding can alter the authorized effect.
- Recommendation: A. The private component uses a bounded, domain-separated semantic representation for the qualification interface only, verifies the native EGLD flag and native nonce constraints, and keeps raw carrier identity separate. Neither that framing nor fixture bounds are proposed as already approved wire allocations, limits or the final `full_batch_legs_digest` representation.

## Q2 — SP2-35 position/state composition and current policy

- A: qualify the existing actual position owner to update the regulated subset of the complete vector in the same native journal as all ordinary and EGLD legs; derive every regulated leg's class, family, current OPEN/profile/local holder/eligibility/restriction and gated-direct authority from the actual policy owner, including source debit, destination credit and original-holder restoration when applicable. Use the native parse once; no grouping or secondary transfer path. Keep the ordinary-only path unchanged.
- B: an equivalent source-supported atomic accounting composition with the same ordered vector, leaf/root, holder and rollback predicates.
- Recommendation: A. The current same-shard preserve-position route does not authorize arbitrary mixed vectors. The component requires the policy, reserve and finish owners and rejects forwarded/callback/SC-held routes; it does not install a default policy or synthesize a root update. Confirm the actual source and destination position/root joins before admitting the route.

## Q3 — AR-03/SP2-46 actual sole native carrier, first consumption and recovery

- A: adapt the actual native multi-transfer result and its sole full return, binding full transport and source effect to the exact canonical native pending item at first application. Integrate the delivery and outcome interfaces with the actual native verifier, canonical consumer and durable replay/recovery owner. Establish one debit, one credit or one full return, no independent original-transaction application, and no duplicate value path after restoration. Qualify actual three-shard transport and recovery.
- B: qualify an alternative compatible native carrier supported by the source, with the same sole-effect, canonical first-consumption, funding, recovery and ordinary-differential predicates; explicit architecture disposition is required.
- Recommendation: A, subject to AR-03, T25/P04 and G23.09. Include real guest WASM where required by qualification, exact canonical consumption, old/duplicate/callback/timeout and partial-leg cross-route composition, and retained native recovery after restart. No second outbox, age-based auto-refund or SC callback path. G24.H: missing/invalid callback or result parsing cannot establish a terminal outcome. The native verifier must not turn a dependency error into absence (G19.H). The SP2-46 owner questions remain controlling.

## Q4 — exact gas/funding schedule and lawful failure disposition

- A: use SP2-46/SP2-79 isolated effect funding, pre-debit reservation and the retained destination/outcome/completion partition, priced by an actual approved schedule; preserve the exact native outcome as an authenticated whole-vector result. The actual native owner must positively establish a deterministic lawful rejection and its charge before a refund; failure to read, restore, authenticate or durably publish leaves the canonical item pending. Confirm actual unused gas, beneficiary, outcome generation and completion custody.
- B: another approved native funding/disposition representation with the same conservation, pricing, custody, replay and atomicity proofs.
- Recommendation: A. No default schedule, inferred price, arbitrary failure classification or terminal timeout is implemented. The destination interface enforces the partition, whole-write-set rollback and one outcome; the failure-disposition witness and actual funding/transport owners are required, not simulated by production defaults.

## Candidate evidence boundary

The private component joins real pinned native multi-transfer execution to existing guarded rollback and source completion, with mandatory owner interfaces. Tests use real native account/trie writes and funding, source and destination shard fixtures, authenticated **fixture** carrier/outcome witnesses, and an actual native full source refund through SP2-46. This proves the component predicates under those witnesses, not that a deployed node now produces/consumes those native canonical carriers, that persisted transport recovers after restart, or that a qualified live gas schedule and position/policy owner are wired. No native dispatch, epoch activation, approved wire allocation or OPEN authority is changed. D74.2 A's hold remains in force.

## Owner disposition applicable to this row, 1 December 2026 (F2)

46-Q1/Q2/Q3 A and F06-4 + 46-Q4 require the original native forward and
return, native pending-item restoration, retained funding and exact replay
proof. Q50.3 requires route-specific proof and refusal until qualified. They
select the approach, not this component's experimental encoding or fixture
policy. Remaining SP2-47 specific format, bounds and owner inputs above are
not inferred from these decisions. See SP2_VALUE_DECIDED.md.
