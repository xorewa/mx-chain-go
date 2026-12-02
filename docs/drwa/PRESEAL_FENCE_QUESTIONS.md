# SP2-38 — Q9 B pre-seal administration and mutation fence

**Pending owner decision; private qualification construction.** This does not
select a production format, grant a role, install a new public operation,
admit Q9 B, remove any HOLD or establish an OPEN acceptance.

## Ownership and controlling clauses

The direct owner is **SP2-38**, tracker L79, P01 all-family bootstrap through
seal/initial OPEN (Plan L560/L628; Part A L6413, C.4 S5 L8380).
The following are obligations of its actual dependencies, not replacements
for the SP2-38 conjunction:

- SP2-32 (tracker L73; A6292–6300): protected admin legs, exact applied-state
  ACKs and restart/redrive. SP2-33/L74: E10 false global burn; SP2-34/L75:
  native type/manager materialization. SP2-36/L77 and SP2-37/L78:
  creator-role/terminal privilege state and per-CEB seal monotonicity.
- A2279–2287, A2472–2487: permanent manager, immutable profile, exact
  assignments/properties, EOA/no-code, supply roles exclusively on the
  current origin, no transfer-role/limited-transfer or global burn.
  D98 retains the distinct creator-transfer profile bit for creator families.
- A2489–2503: seal cannot be reversed within an epoch; every shard must
  acknowledge it. OPEN additionally needs fence-bound quiescence of every
  shard and meta, current admin state, canonical supply, NORMAL and inactive
  emergency head. A2634–2647 (E09/F05): authentic facts must be available
  at the required instant, including before accepting genesis role bindings,
  and before seal; later ACKs cannot retroactively admit earlier operations.
  No physical signed format, extra pre-admission phase or cross-shard fence
  has been selected by that clause.
- A2652–2663: the expected admin hash commits the actual authoritative
  loci; matching it is not a live read. A4424–4436: per-origin accumulators
  and fence-bound quiescence, not sampled global metrics.
- Part B L441–445: genuine protected admin context, shared native manager
  logic without fabricated caller identity, permitted exact grant target and
  result; certificate does not synthesize a native role. B503–505 and B1011:
  exact canonical applied-state ACK and dependencies; B955–960: native
  activation, PA seal and initial OPEN prerequisites.
- F1's `drwa/sp2/f1-open-recommended:docs/drwa/NODE_WIRING.md` Q9
  (L315–345, L455) distinguishes complete C proof from B's separate bounded
  canonical phase. D74.1 C is conditional, D80.14 HOLD remains until a
  complete construction is reviewed. Listed target checks alone cannot
  establish absence of all unlisted holders.

## Candidate evidence

- `setupNativeAdminInventory.go` scans the native main trie at the store's
  own committed root, verifies account/data-root identity and all listed
  local native role facts, excludes every unlisted role item (including
  malformed values), independently excludes native transfer-address state,
  and refuses unknown leaves, uncommitted/unavailable roots or exceeded
  explicit bounds. The scan accepts neither a caller root nor a list of
  purported all holders. It reads actual state, not just a hash. It is
  additional to, **not** an implementation of, the full local temporal
  mutation fence source. The current root and journal are rechecked.
- `setupAdminMutationFence.go` is the private, journaled AdminEffects
  mutation-owner component. It derives a marker from the exact current
  CEB and native manager/role record, exact all-shard readiness credits and
  terminal control funding, plus the actual gated owner's explicit empty
  accumulator. It rejects new AdminEffects.Open before funding/output and
  independently rechecks current facts, binding and marker at phase
  admission, ACK credit and seal. The full pre-seal fence source remains
  independently mandatory. This does not claim an inventory of all origins
  or gate all possible changes to account code/control state. Existing
  lawful retained redrive and settlement are not removed.
- `setupPreSealAdmin.go` reads authenticated canonical phase progress
  only after every exact ACK and terminal carrier complete, validates the
  current CEB/hash and the fence again. The existing presenter validates
  paired native trie witnesses at the actual canonical subject. No raw
  caller commitment is accepted as an assignment proof.
- The joined test uses the real issued token and proposes the explicit
  mint/burn bindings of its actual supply origin. The metachain native
  management record has **no such grants**, and the supply-origin shard
  has **no corresponding native roles**. Both checks refuse without an
  invented role, fence marker or phase credit. Other shards establish
  empty local role inventory in that restricted world. The separate test
  fixtures qualify the read-only inventory, bounded concrete admin-owner
  gate and phase-reader composition; they are not an admitted role
  grant, all-locus fence, or joined lifecycle success.

## Questions for decision

| ID | Open point and options | Recommendation |
|---|---|---|
| QPF1 (SP2-38/32/36) | How is exhaustive native role assignment evidence bounded on production state? A: per-token native index, proved complete from registration and atomically maintained by every assignment/revocation/creator writer including all authoritative loci and exclusion checks; B: explicit bounded committed-root census on a restricted synthetic network only; C: HOLD. A whole state scan is not a consensus resource schedule merely because the output is capped (A12076). | A for production, after exact initialization, writer census, rollback/restart, gas/storage bounds and independent expected cases; B only for an explicitly approved restricted synthetic configuration. Keep HOLD until complete. |
| QPF2 (SP2-32/38, F05) | Which actual protected native grant owner implements CEB-approved origin roles and authentic pre-admission EOA/key/code/control evidence? A: reuse the genuine native shared internal manager grant/revoke path, under the exact approved PA authority and grant effect envelope, actual target facts before CEB acceptance, real native shard application and canonical ACK; B: hold until the exact owner/context and F05 temporal construction is supplied. Direct state planting or a forged CallerAddr is not an option. | A, with reviewed F05 evidence and timing and exact family-specific permitted roles. The current registered token cannot be made eligible merely by changing the expected hash. |
| QPF3 (SP2-38) | What authorizes closing the pre-seal mutation window and admitting the distinct Q9 B phase? A: explicitly selected scoped PA pre-seal action, after exact readiness/grants and before seal, with canonical digest, replay/expiry, funding and currentness; B: an explicitly reviewed two-stage existing PA seal authorization whose first stage binds the pre-seal phase without admitting seal early; C: HOLD or Q9 C only when complete current all-locus evidence is independently demonstrated. An irreversible permissionless freeze is not selected. | A: select separately scoped authorization and exact canonical phase/funding under B, with reviewed pre-seal/PA seal ordering. Retain C/HOLD until approved. |
| QPF4 (SP2-32/36/37/38; SP2-45/46) | What closes every authoritative mutation locus, including F05 account-code/control changes, and every origin of admin/control/value obligations? A: positive owner census and a protected CEB-scoped monotone fence, with every writer guarded, actual complete canonical ACK/terminal accounting, local temporal evidence and independent rechecks through seal/OPEN; B: D74.1 C only if equally complete temporal proof is demonstrated; C: HOLD. A zero accumulator alone is not a fence. | A, retaining lawful servicing of existing obligations and only governed requalification per A2489–2492 as an invalidation path. Do not install the partial marker as the global fence. D74.2 A remains; B requires complete evidence and owner approval. |
| QPF5 (SP2-17/29/38/79) | Approve physical marker/evidence representation and exact admission/read/proof/storage/gas bounds? A: review bounded canonical encoding, key-space, lifetime, recovery/retention and independent positive/negative vectors, measured class-specific resource price and funded redrive; B: restricted reviewed synthetic representation; C: HOLD. | A for production; B only after explicit synthetic review. The experimental framing and test bounds are not defaults or a price selection. |
| QPF6 (separate owning rows) | OPEN also needs Q8 quiescence (D74.2 HOLD), Q10/Q7 supply prerequisites, Q12 independent NORMAL/emergency/owner-and-fence proof (SP2-54), Q13 real SP2-49 authorized native positive supply and Q14 SP2-41/42/50 gated-holder/transfer owner. A: use the exact owning-row constructions plus independent admission and accounting, under existing decisions; B: keep their respective HOLDs. | A after each owner's approved construction is qualified; no use of the pre-seal marker as an emergency, supply, holder policy, funding or OPEN proof. See NODE_WIRING Q7–Q14 and SP2-49_QUESTIONS/SP2-50_QUESTIONS. |

The integrated run must remain in SETUP when the prerequisites are absent.
No approved documents, tracker, factory installer, ordinary-token semantics,
public network or shared branch are changed.

## Task15 — current-CEB native role assignment route

The setup role grant is an SP2-32 protected P06 origin, applied-state
ACK and current-binding obligation (tracker L73; A6292–6300, A3151–3161,
B441–445, B503–505), consumed by SP2-38 (tracker L79; A2472–2487,
B955–960). SP2-34 owns the native manager component. The underlying
native methods exist, but the necessary composed owner does not exist
on this branch:

- `vm/systemSmartContracts/drwaManager.go:35–57, 79–125` requires an
  authentic protocol-only manager context, uses shared native
  `setRolesForTokenAndAddress`, and calls that context to carry the
  effect in the same journal. The production tree has no caller of
  `drwaManagerSetSpecialRole` and no implementation of
  `VerifyManagerMutation`/ `CarryManagerEffect`; only the isolated
  qualification context implements those methods.
- `vm/systemSmartContracts/drwaPublicCall.go:196–213` and
  `esdt.go:218–221` retain the public native mutation boundary.
  `process/drwa/adminCarrier.go:140` uses `DRWAApplyTokenAdmin` as an
  envelope operation label, not an authenticated metachain endpoint.
  Actual `AdminEffects.Open` callers for that operation are the native
  registration readiness producers (`typeMaterialization.go:91`,
  `burnForAllReadiness.go:235`), not a setup role grant owner.
- `factory/processing/drwaAdminEffects.go:66–79` installs only the
  genesis registration source. `process/drwa/registrationBindingSource.go:67–105`
  allows the pre-activation type/false-burn effects, not role assignment
  with a current CEB. `adminEffectDestination.go:371–396` requires a
  nonnil exact source for every other leg; `factory/processing/drwaLifecycleSeal.go:44`
  adds the separate seal gate, not the missing source.
- `LIFECYCLE.md:149–159` locates the protected SETUP operations before
  seal. The exact two origin grants must be applied at the actual native
  metachain role record and the supply-origin shard, with the authenticated
  current CEB, before any pre-seal evidence can honestly be credited.

The combined lifecycle now executes genuine signed originals at the live
metachain boundary for the public `setSpecialRole` and raw
`DRWAApplyTokenAdmin` label. Both refuse, no AdminEffect leg is emitted,
the exact management record is unchanged and the native shard role keys
remain absent. This is a negative test of the missing route, not an
attempt to invent a protected approval. The existing native inventory,
pre-seal, seal and OPEN checks refuse without planted grants. The positive
isolated pre-seal fixtures remain separately labelled. QPF2 remains the
owning question; neither a fabricated protected context nor installing
the registration binding source as a current-CEB source is a remedy.
