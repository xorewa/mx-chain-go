# SP2-53 — P09 administrative transfer: source-supported questions

## Existing code and scope

Reviewed the complete SP2-53 tracker row (L92), including the carried SP1 T21, T40 and U-CLASS C23/C24/P4 obligations. Controlling architecture: v4.2.8 A1647–1696, A4682–4835, A5540–5563, INV14 (A6311–6314), S11 (A8386), E.10/B1/O-N6 and F.1/O-02. Plan L568. The base is `31deb9a3dab28731b0fd0502866709218603b78a`.

| Existing owner at base | Finding |
|---|---|
| `process/drwa/governedActionRecords.go:38–49,482–535,727–819` | Existing metachain GAS envelope/digest/action nonce, active set, authorization/start and shared journal; generic start accepted the host's arm/lifetime result. No administrative-transfer-specific profile or projection construction. |
| `process/drwa/governedActionRecords.go:820–end` | Unstarted EXPIRED/STALE_BINDING cleanup only; no armed source-witness terminalization. |
| `process/drwa/governedActionTime.go:53–108` | Existing typed inclusive/exclusive start and source time predicate. |
| `process/drwa/sourceGrantRecords.go:22–46,235–391` | Existing durable OPEN/CONSUMED/CLOSED_UNUSED grant, explicit canonical verifier, debit/ATES/OpenEffect host, proof-driven closure and ACK; no actual source owner installed. |
| `process/drwa/authorityConstitution.go:569–591,728–761` | Synthetic scoped PA proposal/arm, unsigned driver, class approval construction; no native lawful role/CEB/evidence resolver. Third role provision in the synthetic qualification does not allocate a production role (C23). |
| `process/drwa/activationClassHost.go:62–81`; `activationIngress.go:137` | Activation owner initializes counters; proposal/authorization/start/effect/cleanup refuse. No P09 native ingress. |

SP2-45 `b768957d72` and SP2-46 `75b5f53cef` are integrated locally without changing their files. SP2-45 adds `governedActionTime.go:119` bounded expiry and `sourceGrantOutcome.go:27` exact canonical source observation. SP2-46 adds `valueEffectCompletion.go:65` borrowed-journal value completion/funding/accumulator join, not a native transfer route. The existing sourceGrantHost remains the sole place for source debit, ATES and value owner work.

SP2-53 adds private administrative GAS class composition in `process/drwa/administrativeTransfer.go` and `governedActionRecords.go`: a nonzero timelock and explicit admitted purpose/complete bound body at proposal; exact current PA arm via existing Start; independently bounded expiry from SP2-45; exactly one immutable projection in the shared atomic GAS IN_PROGRESS/output boundary. The destination-routed source component binds receiver to the frozen source holder and exact body, not the ordinary fee payer. It invokes the existing source grant owner, not a new debit/nonce/permission. A canonical retained CLOSED_UNUSED(EXPIRED) observation of that exact projection allows armed GAS EXPIRED and removal from the active set, with mandatory class-owned funding finalization and retained arm identity. No local timeout or consumed/open/missing source record closes GAS. The exact proof-dependent duplicate is no-write. No ordinary token operation or existing dependency interface changed.

The current class host is still intentionally fail-closed. Account-trie, T04/T05, canonical result reader and real shard coordinator component tests are not evidence of a production lawful authority, ESDT value carrier, finality producer, native transaction funding or programme recovery contract.

## Decisions required from the owner/approved programme inputs

### Q1 — T21/GAS and C23/C24/P4 lawful class owner
- A: admit the actual metachain class host using the existing GAS and scoped-authority owners: exact CEB purpose/body/schema/current versions and a distinct eligible third scoped approval for EXTERNAL_ORDER and PROGRAM_WIND_DOWN, with PA+ATA minimum for HOLDER_RECOVERY/REDEMPTION and PA arm for all. Specify each purpose's separate lawful PROPOSED-only cancellation authority and alternatives.
- B: admit a source-supported equivalent authority composition, preserving exactly the same approval independence, purpose constraints and phase bounds.
- Recommendation A; no production inference of the third role from protocol root or synthetic matrix, no universal cancellation, no holder challenge as an authority. Specify actual authority versions, certificate/evidence codecs, initialization, CEB resolver and admitted T42/T43/T25 inputs together before exposing a route. At arm, the resolved class/lifetime must come from the current exact binding, not the transaction; the frozen resolver must remain read-only and be usable during later canonical observation even if the CEB becomes stale.

### Q2 — F06 maximum, stale closure and terminal source observation
- A: adopt the SP2-45 class bounds within the admitted network maximum and exact retained projection expiry; confirm CLOSED_UNUSED(EXPIRED) -> GAS EXPIRED and canonical CLOSED_UNUSED(STALE_BINDING) -> the action-specific safe CANCELLED with distinct armed coordinates/reason. Preserve both proofs and retired replay barriers. Specify exact STARTED/TERMINAL ack identity and retained terminal mapping from canonical ATES Settled/Refunded.
- B: select the other architecture-permitted action-specific safe terminal mapping with the same proof, finality, durability, and active-set/funding prerequisites; supply an approved representation.
- Recommendation A, conditional on approval of the stale mapping and actual S/H/M/B source producer, trigger, payer/funder, compaction/retention and terminal carrier representation. Current candidate only terminalizes exact canonical expired UNUSED, with an explicit native-owner finalization gate. A stale source grant can close against debit immediately on its separate proof, but without the selected metachain mapping the GAS stays IN_PROGRESS. CONSUMED observes source execution, not settlement. No guessed lifetime, no missing ACK or absence oracle, no later auto-expiry. Canonical source ATES terminalization is not supplied by the grant reader.

### Q3 — source-holder destination-routed ingress and actual value effect
- A: adapt existing ordinary transaction authentication/fee validation and protected destination dispatch to the exact admitted P09 operation, receiver=source holder, resolving class/body and canonical local grant. Reuse SP2-45 source owner for consumption/closure, SP2-46 value owner for cross-shard completion; native source host performs exact holder debit/ATES/OpenEffect and ACK together, or same-shard debit/credit/Settled atomically. Authenticate the complete native result and refund the exact original balance only on a canonical refunded outcome.
- B: prove another source-supported native destination-routed carrier with the same sole source debit/sole value effect, canonical finality, exact body and funding guarantees.
- Recommendation A and SP2-46 Q1–Q4, with actual gas/relayer rule O-T8/O-T9/O-L11, T21/NATIVE route/fee/body/effect ownership and ordinary-flow invariance demonstrated. Source checks the token and holder **administrative-transfer** restrictions rather than holder signature, positive holder facts or HOLDER_SEND; destination uses ordinary EOA/admission/compliance including permitted capacity, except the exact terminal sink receiver waiver for an admitted REDEMPTION or PROGRAM_WIND_DOWN in WIND_DOWN. It is not a general destination waiver, not an authority assigned to a submitter, and never a supply-origin administrative source in wind-down. FAIL_SAFE/REQUALIFYING deny. Real policy/ATES/funding predicates must be implemented by the authenticated source owner; a fixture host is not such evidence.

### Q4 — O-02 approved programme recovery input, not a new policy choice
- A: where the programme promises recovery, approve the precise applicable CEB HOLDER_RECOVERY purposes/circumstances, including any supported lost-key, estate/successor or bounded mis-credit cases, destination eligibility/capacity, evidence, challenge/timelock and PA+ATA independent authority. Do not silently narrow estate/successor to same holder. Approve any represented mistaken-identity M15/M19 merge/split rule separately.
- B: where general recovery is not required, approve explicit consequence acceptance and the absence of incompatible promises; retain mandatory burn-and-retire collection requirements separately.
- Recommendation apply A or B according to each approved programme; O-02 already selects this conditional policy. No universal recovery purpose, guardian-driven bypass, automatic exit, recovery promise, default destination or programme mapping is inferred. The frozen class owner must refuse absence of an applicable approved purpose; a source host must still check current restrictions, lifecycle, exact balance and destination policy. The fixture tests exercise admitted/absent/refused composition only, not an admitted programme.

### Q5 — B1/O-N6 recovery and serviceability
- A: demonstrate restoration over the supported upstream native lifecycle and exact canonical source/projection, ATES/effect/funding/ack identities. Record programme acceptance of potentially indefinite pending/retirement delay and real lawful continuation after restoration.
- B: if a programme requires stronger availability, submit its measurable requirement and a demonstrated compatible native solution before activation.
- Recommendation A unless the programme supplies a stronger supported requirement. No timeout, fabricated refund, duplicate source debit, new outbox or reset protocol. Actual native runtime evidence and O-02/provider governance inputs remain separate acceptance gates, not waived by the component tests.

## Owner disposition applicable to this row, 1 December 2026 (F2)

F06-1/F06-2/F06-3 A and F06-4 + 46-Q4 A for qualified routes select the
existing bounded projection, native canonical history and exact source
owner approach. The component's qualified expiry-only mapping is retained;
no unapproved stale terminal mapping or programme-specific purpose is
inferred. 46-Q1/Q2/Q3 A and Q50.3 require the actual source-holder route,
retained price/driver and restoration proof before it can be admitted. See
SP2_VALUE_DECIDED.md.
