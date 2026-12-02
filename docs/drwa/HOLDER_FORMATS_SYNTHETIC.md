# Holder record formats — proposed synthetic localnet profile

**DRAFT / DESIGN_OPEN — revised after independent review; explicit owner approval pending.**
Not a released codec, policy schedule, certificate KAT, admitted holder, or
authorization to install a writer. Scope: the first plain native signed
same-execution-shard fungible forward transfer, preserve-and-close,
gated-direct, as selected in owner Q14/Q50.1. This is a record-format proposal,
not a transfer, route, governance, resource, or finality implementation.
Q12/Q12.1 requires an explicit first-record proof; neither an empty slot
nor an existing EOA is positive admission. Entry 176 reorders work only.

**Source lock.** A = Part A, `RWA_Architecture_v4.2.8.md`, SHA-256
`d2f6ea1d4036c32e8778da53f135961de91cf0d8576c930fb0dd76651e1c7831`;
numbers prefixed A are its physical line numbers. N = node round 19
`4c77026064ddb98ced1bf948cd0dcd088a248a2c`, paths relative to N.
C = vmcommon `f15e7a9fce708a937ffbff92749ac22b7cb61e12` selected by N's
go.mod. Owner Q12/Q12.1 and Q14/Q50.1 govern this draft; The holder writer requires authority, decoder, profile/CAS, writer and
current-factor dependencies. None are supplied by opaque readback alone.

## 1. Common byte grammar and namespace

A973–976, 1005–1015, 5506–5516, 5616–5644, 7069–7091 require a single
protected canonical format, exact locus and finite resource bounds. A does
not allocate its concrete bytes. The following **proposed experimental
encoding** reuses N's native Gogo Batch rather than creating a new codec:
`process/drwa/registrationRecords.go:81–139`,
`holderDecisionAdmission.go:29–49`, `pendingFinalRecords.go:17–97`,
`emergencyHeads.go:146–230`. All record names below are case-sensitive.

| Symbol | Exact bytes in this draft |
|---|---|
| `B(x1,...,xn)` | Native Batch repeated bytes field 1; each item is `0a || protobuf minimal unsigned varint(byte length) || bytes`, in the specified order. Empty item is exactly `0a00`, not field omission. |
| `U64(n)`, `U32(n)` | unsigned big-endian, exactly 8 and 4 bytes respectively; no signed/variable-width encoding. |
| `Bool` | exactly one byte, `00` or `01`; no coercion. |
| `T` | raw native token identifier, 10–17 ASCII bytes: ticker `[A-Z0-9]{3,10}`, hyphen, `[a-f0-9]{6}`. C `common.go:9–13,40–91`; N uses `vmcommon.ValidateToken`. No normalization; resolve actual regulated token/programme locally. |
| `W` | 32 native address bytes (not Bech32, hex or a public identity field). B3 is independently checked from actual account state. N `holderDecisionAdmission.go` checks `len(core.SystemAccountAddress)`. |
| `H(x)`, `H32` | BLAKE2b-256 of exact bytes / exactly 32 bytes. N `cmd/node/config/config.toml:889`, `qual_f1_emergency_heads_test.go` use native blake2b. Bind effective native hasher; never silently substitute. |
| `P` | byte string `ELRONDDRWA@head@` (N `pendingFinalRecords.go:17–20`, native `core.ProtectedKeyPrefix`; N `qual_drwa_genesis_protected_state_test.go` shows ELROND prefix). |
| `t` | evaluated native execution header time in unsigned milliseconds; not local clock, resolver time, provider timestamp or user timestamp. A1090, 1692, 5571–5585; N `headertime/evaluatedHeaderTime.go`. |

All frame counts and fixed widths below are mandatory. Bound raw input before
decode, check field count, reject unsupported tags, unknown fields, duplicate
or omitted fields, overlong varint, trailing bytes, invalid lengths and
noncanonical encodings; re-encode to exact equality. Frame/field bound proposal
in §6 is not a release limit. Token format is not token existence. Address
width is not EOA evidence. Authority version is U64 **including zero** where
the actual admitted set has that version (N `certificateContract.go`, owner
decision 64); CEB epoch must be nonzero and exact current.

Only the actual holder's execution shard accesses the holder's records on
`core.SystemAccountAddress` through typed native DRWA ownership
(N `protectedState.go:12–67`). There is no user-key reservation, raw input
key writer, SC mapping, globally replicated holder bit, cross-shard read,
or new store. Every lookup derives its key internally from canonical class,
token and wallet. Unsupported, missing or unavailable authoritative state
denies (not a permissive zero/default).

### Logical and physical keys

| Record | Exact proposed key bytes | Basis |
|---|---|---|
| HolderProfileState | `Kp(W) = ASCII("ELRONDDRWA@holderProfile@experimental1@") || B(W)` | New proposed allocation, per-account not token-scoped: A987, 1005–1015, 2019–2037, 5631–5632. Not already in N. Direct retained compatibility state in the byte specimens only; canonical layout open (H4). |
| Eligibility | `K(E,T,W) = ASCII("DRWA@holderDecision@experimental1@") || B(ASCII("EligibilityDecision"),T,W)` | Exact existing N `HolderDecisionKey`, A988, 2824–2849. |
| Financial crime | same prefix, `B(ASCII("FinancialCrimeDecision"),T,W)` | Exact existing N `HolderDecisionKey`, A989, 2878–2896. |
| Holder emergency head | `Kr(T,W) = ASCII("DRWA@emergencyHead@experimental1@") || B(T,ASCII("HOLDER"),W)` | Exact N `EmergencyHeadOwner.key`, A990, 4578–4599, 4620–4623. |

For each decision and emergency head (logical key `K`), reuse the existing
pending/final layout: physical `F(K)=P||"final@"||B(K)`,
`Q(K)=P||"pending@"||B(K)`. A5203–5211 describes a versioned pending
path; N implements a single physical slot with version inside its value.
The one-slot layout is an explicit proposal (H2), not a settled substitution for A5203. A versioned path would still need a single-live-successor guard. Exact
pending and final value in N `pendingFinalRecords.go:71–97`:

```
B(K, U64(version), predecessor, body, origin)
```

A5208–5235: predecessor is empty only upon separately established first
record, else H(exact current **outer final value**, not body hash);
`origin` comes exclusively from authenticated native originating execution
identity (N `finalityImport.go:244–266`); 32 bytes in proposed local hash
profile; no caller-selected origin. The version in every body equals outer
version. Registration of the finalization item
`P||"item@"||B(origin,K)` and origin manifest
`P||"origin@"||B(origin)` remains N's native importer and journal contract,
not an additional holder writer or a proof of finality. A bounded finality
item and payer/reserve are mandatory. Native canonical promotion moves the
exact candidate to F, removes Q and its item, publishes native authoritative
observation in the same rollback boundary (A5219–5235). While pending,
only the previous final head is gate-usable. No authority self-finalization.

## 2. Exact record bodies

Widths are proposed codec widths; Part A is the authority for the meaning,
not a source of unselected binary allocations. Field order is Part A's
order, except the existing emergency codec includes its persisted profile
reference. Each row gives payload width (Batch framing overhead is additional).

### HolderProfileState — `B(Bool(marked),U64(control_epoch))`

| # | Field / type | Part A |
|---:|---|---|
| 1 | marked, Bool (1), stored value must be true; UNMARKED is the proved pre-inception state, never a retained false/reset marker | A987, 2019–2025, 5631–5632 |
| 2 | control_epoch, U64 (8); initialize only to 0, preserve exact existing value including nonzero | A987, 2019–2029, 5730–5733 |

13 encoded bytes; initial body hex `0a01010a080000000000000000`.
No authority version or token field in the body. The proposed key is one
compatibility fact per local wallet across tokens/programmes (H3); A987
and A2019 support this, but A2691/A11345 require programme independence.
The lack of a later epoch writer limits coupling. A token-scoped key
would isolate markers and require separate first proofs and CAS per token.

**Canonicality is open (H4).** The direct Kp write in the fixtures is
co-journalled with the first decision's pending write. It relies on the
immutable epoch (A2025, A11655), rollback atomicity and the requirement for
a separate final positive decision; this is nevertheless an exception to
the literal A3939 rule for authoritative records and needs explicit owner
approval. The alternative is a pending profile candidate promoted canonically
before, or atomically with, the dependent first decision's promotion. That
follows A3939–3940 but needs a profile envelope/key, ordering, CAS across
concurrent classes, rollback and finalization reserve design; no selected
bytes for that alternative. Neither permits a provisional marker to
authorize a positive transfer. No guardian, key handover
or policy-counter writer; guardian operations retain upstream behavior
(A2014–2046, A1079, 5730–5733). B3 requires an
actual native EOA without contract code; guarded/pending/active guardian
status neither disqualifies nor alters the epoch. A once-created marker
must never be deleted, reset, pruned, recreated or repurposed. Existing
nonzero epoch is valid after reading the exact retained state; the first
writer cannot choose it. A malformed expected state refuses.

### EligibilityDecision — `B(T,W,U64(ceb_epoch),U64(decision_version),U64(holder_control_epoch),Bool(may_hold),Bool(may_send),Bool(may_receive),Bool(transfer_locked),Bool(receive_locked),U64(valid_from),U64(valid_until),decision_commitment,U64(authority_set_version))`

| # | Field / type | Part A |
|---:|---|---|
| 1 | token_id, T | A2825, 2821, 2691 |
| 2 | wallet, W | A2826, 1006–1007 |
| 3 | ceb_epoch, U64 (8) | A2827, 1087–1090 |
| 4 | decision_version, U64 (8), monotonic exact next | A2828, 2847–2849, 5210–5211 |
| 5 | holder_control_epoch, U64 (8) | A2829, 2019–2029 |
| 6 | may_hold, Bool (1) | A2830, 1087 |
| 7 | may_send, Bool (1) | A2831, 1088 |
| 8 | may_receive, Bool (1) | A2832, 1089 |
| 9 | transfer_locked, Bool (1) | A2833, 1088 |
| 10 | receive_locked, Bool (1) | A2834, 1089 |
| 11 | valid_from, U64 ms (8) | A2835, 1090, 2843, 5571–5575 |
| 12 | valid_until, U64 ms (8) | A2836, 1090, 2843–2845 |
| 13 | decision_commitment, H32; opaque confidential artifact commitment | A2837, 2842–2843 |
| 14 | authority_set_version, U64 (8) | A2838, 2029, 1225–1244, 2574 |

`valid_until > valid_from`; checked subtraction `valid_until-valid_from
<= admitted eligibility maximum` is the fixture candidate (H8).
A2843–2845 does not select the reference point. A write-time horizon
(`valid_until - t <= max`, with expiry after t) would bound the time
until expiry including any scheduled start, like A2893–2896; the
start-based cap alone does not bound future scheduling. Whether future
starts are allowed at all, and any advance limit, is a separate owner
choice. No such extra predicate is represented as approved. Gate time inclusive on both ends (A1090, 5571–5575); cap applies
to writer, not a caller-chosen unlimited window. Distinct flags are
independent; e.g. may_hold=false and may_send=true is a lawful restrictive
decision, subject to CEB policy, not a malformed byte encoding (A1092–1094).
Commitment admits no raw identity, investor class, jurisdiction, evidence
or PII (A2816–2821, 2842–2843). Actual off-chain artifact commitment
construction needs approval (§6); vector digest is a synthetic fixture only.

### FinancialCrimeDecision — `B(T,W,U64(ceb_epoch),U64(decision_version),U64(holder_control_epoch),Bool(compliance_cleared),U64(clearance_valid_until),decision_commitment,U64(authority_set_version))`

| # | Field / type | Part A |
|---:|---|---|
| 1 | token_id, T | A2879, 2691 |
| 2 | wallet, W | A2880, 1006–1007 |
| 3 | ceb_epoch, U64 (8) | A2881, 1100 |
| 4 | decision_version, U64 (8) | A2882, 2028–2029, 5210 |
| 5 | holder_control_epoch, U64 (8) | A2883, 2019–2029 |
| 6 | compliance_cleared, Bool (1) | A2884, 1100, 1105–1106 |
| 7 | clearance_valid_until, U64 ms (8) | A2885, 2893–2896, 5583–5585 |
| 8 | decision_commitment, H32 | A2886, 989, 2874–2893 |
| 9 | authority_set_version, U64 (8) | A2887, 2029, 1225–1244, 2574 |

At write require expiry strictly greater than evaluated header time and
`expiry - t <= CEB.max_clearance_lifetime` (checked subtraction equivalent
to the stated cap without overflow). Gate allows equality `t<=expiry`;
false/missing/stale/expired all deny as `COMPLIANCE_RESTRICTED` without
disclosing why (A1100, 1105–1106, 2891–2896). No provider timestamp,
reason code, case contents, investor attributes, Travel Rule decision or
oracle call on chain (A2891–2903). A restrictive successor is not a positive
clearance.

### Holder EmergencyRestrictionHead, local holder scope

Reuse N `emergencyHeads.go:146–230,238–264,440–467`, not a second
emergency schema. Head body:

```
B(T,"HOLDER",W,profile_id,U64(version),restriction_id,U64(operation_mask),
  Bool(active),U64(authority_set_version),activated_at_ms,lifted_at_ms)
```

| # | Field / type | Part A |
|---:|---|---|
| 1 | token_id, T | A4583, 4578–4579 |
| 2 | scope_kind, ASCII HOLDER (6) | A4584, 4620–4623 |
| 3 | subject, W | A4585, 5508 |
| 4 | profile_id, nonempty admitted profile-reference bytes (bounded; exact current ID on inception, preserved thereafter) | A4606–4607 (N includes this field for persisted interpretation) |
| 5 | version, U64 (8) | A4586, 4598–4602 |
| 6 | restriction_id, H32, formula below | A4587 |
| 7 | operation_mask, U64 (8) | A4588, 4606–4624 |
| 8 | active, Bool (1), iff mask nonzero | A4589, 4629–4635 |
| 9 | authority_set_version, U64 (8), **proposed narrowing of N's opaque AuthorityVersion bytes** for the initial/add class | A4590, 4587, 5725–5727 |
| 10 | activated_at_ms, empty (absent) or U64 (8) | A4591 |
| 11 | lifted_at_ms, empty or U64 (8) | A4592 |

Optional times are explicitly empty in the first-transfer profile candidate:
N `docs/drwa/SP2-54_QUESTIONS.md` proposes omission; if independently
approved to populate, only native evaluated header milliseconds may supply
them. No time-based lift/expiry (A4670–4672).
`restriction_id = H(B(domain,Kr,U64(version),U64(mask),U64(authority_set_version)))`.
N `restrictionID` has the exact frame/hash formula; new proposed
domain input `B(drwa_network_domain,ASCII("DRWA@emergencyHead@experimental1@"))`
separates the network and existing record class; no caller-selected domain.
Actual network domain is A1146–1156, not a fixture constant.

Proposed bit allocation follows the ordered A4608–4618 list and the
existing synthetic N `qual_f1_emergency_heads_test.go` profile
`TokenBits=0x3f, HolderBits=0x1c0, FirstVersion=1`:

| Bit | Value | Meaning |
|---|---:|---|
| 6 | 0x40 | HOLDER_SEND: source holder-authenticated forward debit |
| 7 | 0x80 | HOLDER_RECEIVE: destination ordinary holder-forward credit |
| 8 | 0x100 | HOLDER_ADMINISTRATIVE_TRANSFER: retain meaning; **not** a plain forward-transfer veto |

No token bits 0–5 or other/reserved bit in a holder head. Mask 0 iff
inactive for any persisted head. A1112–1114 and A4596 require no applicable
active restriction and at most one current head; neither requires an
explicit inactive head for every holder. The basis for an explicit first-head
contract is the accepted SP2-54 Q12.1 recommendation (N
`docs/drwa/SP2-54_QUESTIONS.md:49–52`): bounded native proof of
nonexistence, no census, no absent-as-inactive default. It leaves A/B open
(see H7 below).
The companion token-scope head and other transfer gates remain mandatory;
not specified here. No holder census is introduced (A2738).

N stores the head in the existing ten-field emergency candidate body:
```
B(head, operation, U64(previous_version), previous_id,
  U64(ceb_epoch), ceb_hash, profile_id, lifecycle, plane, authorization)
```
A4598–4604, 5689–5693, 5725–5738: operation exact ASCII
`initialize` / `add` / `release`; previous_id empty only at explicit
inception, otherwise H32 prior restriction_id; predecessor version
U64; current epoch, hash H32, profile, exact local lifecycle and plane
copy the native admission view, authorization is bounded nonempty
operation-specific evidence. N hashes this exact candidate with only
authorization replaced by empty for the authority proof; outer final
predecessor separately equals H(exact previous outer final value). All
semantic equalities verified before accepting the complete candidate.
The pure head KAT does not certify that underlying authorization.

**H7 — two first-head choices (both unapproved).**

- **A (recommended):** first restriction is active version 1, previous
  version 0 and previous ID empty, via the Emergency Authority's additive
  deny route with native first-record proof. A never-restricted holder
  passes only E1 on an authenticated proof of absence of any earlier
  canonical-final head, re-evaluated at transfer time for the exact
  current committed state and local execution view (§3). Bare missing
  bytes, read failure or unexplained history deny. No inactive head is
  manufactured. A5691–5693 and A5734–5736 require the first additive
  deny to work before onboarding even in FAIL_SAFE (unless terminally
  sealed). This requires an explicitly qualified change to N's first-add
  admission, not a reinterpretation of its initialize command.
- **B:** a separate inactive version 1 (mask 0, previous version 0,
  empty previous ID) must become final before ordinary use. Recommend
  the programme administration authority as the separately authorized
  inactive-head creator in NORMAL, subject to owner selection and
  a qualified exact native certificate purpose; not implicit CDA/FCA
  power, nor a lift of an existing deny. In NORMAL N requires two final
  transitions for a first restriction: inactive initialize, then add.
  In FAIL_SAFE N refuses initialize (even inactive) at
  `emergencyHeads.go:422–432` and add without prior at :444–449.
  Consequently B **cannot work unchanged**. For a holder without a
  head in FAIL_SAFE the Emergency Authority must be able to establish
  an active version-1 first deny directly with the native first proof
  (no inactive creation, no marker, no earlier positive); this needs
  a separately approved and qualified first-add change to N, as in A.
  Otherwise B violates Part A A5691/A5735 and is not eligible for approval.
  E1 still denies missing heads for ordinary transfers under B.

Until selected and qualified, missing head denies on the current native
route. The existing vectors deliberately model N: initialize only in
NORMAL, and add needs an existing head even in FAIL_SAFE. Their refusal
of creation during FAIL_SAFE records the unresolved source limitation,
not a proposal to suspend Part A's additive protection.
Add can only write active nonempty superset, including equal-mask fresh
successor (A4629–4638); strict narrowing/lift needs the independent class
floor (A4633–4636), no FAIL_SAFE lift, terminal seal always wins, no new
timelock. Exact release multi-set authority reference semantics remain
open; do not generalize the single-set U64 proposal to release without
review. First plain transfer requires the selected H7 first-head/read-side contract, not release semantics.

## 3. First-record proof and native CAS — separate from a head or certificate

A2019–2037, 5210–5235, 5631–5644 and 5728–5745; owner Q12/Q12.1.
Neither `ReadLocalFinalHolderHead=[]`, missing trie/path, absent
marker, EOA presence, prior API query nor a claimant's zero version is
evidence of never-established state. A root is not by itself history.

**Proposed local proof construction (no new persisted replay record):**
in the freshly admitted synthetic native genesis/profile, attest exact
namespace initialization/ownership, complete protected-state lineage
and absence of these holder records in the accepted genesis inventory.
Use the authenticated local prior committed state (exact shard,
header identity, accounts root, system-account value/data root), with
complete native state available, and verify the internally derived key
nonmembership at that root by the native authenticated state reader.
Require prior accepted transitions to preserve the permanent profile,
every current final head and replay barrier, no legacy conversion,
deletion/reset/pruning/migration, and validated restart continuity.
The retention evidence must include the pinned-source writer/reachability
inventory (A7092) of the profile and final-head prefixes, including every
mutation owner: N `pendingFinalRecords.go:306–322` only writes nonempty
final values on promotion. This is a required evidence artifact, not
a claim the full inventory has already been proved.
Only then can nonmembership prove no earlier **canonical-final head**
was installed for this logical key (or no committed profile marker for
Kp). A previously attempted/committed pending candidate is not a final
head. Before re-submission after an ambiguous/refused attempt, the
submitter must obtain trustworthy canonical nonapplication/closure
evidence (A5717–5718), not merely observe absence of Q. This is not
an extra native certificate predicate (§4). This is not a claim that no transaction was ever
attempted. A missing system account, incomplete state,
unknown lineage, invalid root, unavailable trie, or expected prior
record with missing bytes refuses. Do not use a membership-proof failure
as nonmembership: N `trie/qual_drwa_authenticated_projection_test.go:15–33,
114–132` explicitly shows native missing-key GetProof does not produce
a nonmembership witness. Reuse exact-root full local state, not a new
Merkle scheme, history scan or remote proof. Admission of the precise
native committed-state reader, initialization/retention lineage and
proof extraction remains an explicit first-consumer gate.

For independent review and KATs this draft specifies a **transient native
first-record proof descriptor**, not a transaction field or a persisted
key, generated only by that native proof owner:

```
B("DRWA/FIRST_RECORD/experimental1", K, U32(shard), header_hash,
  accounts_root, system_data_root, B(keys_in_order), profile_id)
```

| # | Field / width | Source/meaning |
|---:|---|---|
| 1 | discriminator ASCII, 31 bytes | Proposed separation of the first-record proof contract, A2019–2037, 5210 |
| 2 | K, exact logical key above | A1005–1012, 5210, 5508 |
| 3 | shard, U32 | A5508–5514, 5685–5686 |
| 4 | header_hash, H32 | A5222–5226 (authenticated canonical inputs) |
| 5 | accounts_root, H32 | A5222–5226, 5730 (local authoritative state) |
| 6 | system_data_root, H32 | A1005–1012 (authentically linked system account) |
| 7 | nested B of nonmembership keys, exact list below | A2019–2037, 5208–5211, 5631–5644 |
| 8 | profile_id, admitted nonempty reference bytes | A1019–1022, 4606–4607, 5618–5620 |

No independent storage key for the proof descriptor: it refers to the
existing protected keys it proves. For profile initialization use
K=Kp with list `[Kp]`; for decision or restriction inception use
K=K(E/FCA or restriction) with `[F(K),Q(K)]`. These are exact
ordered bytes, not wildcards. A descriptor without its authenticated
state, native nonmembership outcomes and retention premises is
**not proof**; the test decoder uses explicit inert fixture premises,
never sets a native verified context.

At the writer, re-resolve actual state and exact local
current CEB/authority, then under the original native journal and
scheduler dependency for Kp and K:
- First profile: compare expected unmarked proof and current Kp
  nonmembership, initialize `{true,0}` only after B3. H6 asks whether
  every first accepted decision, even one granting nothing, requires
  B3 and creates the marker (recommended by A2021), or whether a
  wholly restrictive decision can be written without either (A5729's
  positive-only wording). The latter needs an explicit control-epoch
  binding and later admission rule, not a default epoch or implicit
  positive. The existing specimens require B3 and a marked or
  initialized profile. If already
  marked, use the exact stored epoch, not zero or a second initialization.
- First class/subject record: independently establish its exact
  first-record proof, empty pending slot, candidate version 1 (proposed)
  and empty predecessor. A prior different class/token may already mark
  this wallet; that is not a proof that this class has a predecessor.
  An existing class head without a valid marked profile is inconsistent
  for positive decisions; refuse, not repair. Emergency is independent
  of Kp and does not create it.
- Successor: exact current decoded F, exact prior version and hash,
  exact successor version `prior+1` checked for overflow, empty Q (or
  authenticated exact retry under N/Part A; conflicting pending refuses).
  Recheck both slots and authoritative dependencies, no overwrite of a
  concurrent winner. Under the direct H4 candidate co-journal marker CAS, candidate, replay effect,
  funding/finalization item and original native operation state. Neither
  marker alone nor pending body makes a decision gate-readable. Under
  pending/final H4 both required states must be canonical-final.
- A CAS loser that observed the winner provisionally must re-resolve
  committed predecessor after winner rollback; no publication/reuse of
  the rolled-back derived result (A2035–2037; A1246–1248).
  Existing first-record absence is never inferred from read fault.
- Plain gated-direct uses **no TransferAuthorizationNonceState creation
  or consumption**. For separately admitted authorization-mediated
  eligibility onboarding, create that state to 0 only on proved first
  initialization, same journal, permanent thereafter (A2851–2858,
  5739–5742). Not a holder-decision replay nonce and not in this draft's
  positive route.

## 4. Writer authority, exact binding and one-time use

A1129–1187, 1200–1229, 1234–1248, 1321–1350, 2574–2575,
5723–5745: only exact CEB-bound programme-scoped purpose authority,
with independently authenticated owner/scope/appointment and immutable
set ID/version/hash/predecessor, current locally resolved CEB and
dependencies. N `authorityConstitution.go` (`scopedDecisionWriter`,
`scopedWriterContext`, exact requested role; do not import fixtures as
writer state) / `certificateContract.go` / `protectedAdmission.go:355–385`.
A certificate verifies detached ordered Ed25519 m-of-n on H(canonical
certificate body), no BLS or native transaction-signature substitution.
D01 within-set n>=5, ceil(3n/5)<=m<=n plus admitted stronger role floors;
no duplicates, unsorted/out-of-range indices, unknown scheme or shared
keys satisfying independent slots. N's R03 scoped role row requires
one certificate from the exact current CDA or FCA respectively; the
other role cannot write the decision. Current local authenticated set
must resolve all required bindings and class floors. Signing key control
or a relayer paying gas is not authority.

| Binding | Required construction and source |
|---|---|
| Network and operation | A1146–1164: derive D=H("DRWA/NETWORK/v1" || chain_id || canonical_genesis_block_hash), exact bytes, not genesis input. N scoped cert operation tag `DRWA/SCOPED_AUTHORITY/experimental1`, version 1 (experimental); operation/class separated in request kind/digest and logical K. |
| Programme/token/wallet | A1006–1007, 2816–2829, 2879–2883, 5698–5709, 5725–5727. Locally derive authenticated programme scope and owner, canonical K from class/T/W, exact target receiver and local shard. Scope/owner cannot be inferred from a payer or from key possession. |
| Class/role | A988–990, 1323–1348, 5663–5668; Eligibility CDA; Financial-Crime FCA; emergency add EA; release PA + independent scoped release and applicable high-impact floor. No positive/deny authority crossover. Inception role remains an owner question. |
| CEB epoch and dependency | A1087–1100, 2691, 2574–2575, 5672–5689, 5747–5749; exact local current epoch/hash/dependency hash, profile and set-version binding; no old-CEB preprovisioning, prepared pointer or generic shared authority. |
| Holder control epoch | A2019–2029, 2829, 2883, 5730–5733; in signed body, exact marked state or proved first zero. Emergency is not a positive holder decision and has no fabricated control epoch. |
| Version/predecessor | A2847–2849, 4598–4602, 5210–5211, 5737; body version, current final predecessor H(full final bytes), prior version, empty only with proof; emergency also restriction_id and previous version. |
| One-time use | A1234–1248, 5210–5211, 5717–5718, 5744–5745. Proposed state-derived expected predecessor version as certificate nonce (see below), exact predecessor and version CAS, one live Q, atomically held until canonical promotion or rollback/non-application; at most once per committed predecessor, not once per attempt. No unbounded extra replay table, no copy from transfer nonce, no CEB-reset. |
| Expiry | A1234–1244, 1692, 2843–2845, 2893–2896: detached certificate `not_before<=t<=valid_until` and class maximum (checked subtraction), separate from eligibility/clearance windows. No certificate expiry disposes a committed record or creates a new authorization. |
| Route | A5660–5718, 5720–5745: direct native same-shard destination handler for this first case, ordinary transaction signature/nonce/guardian/fee checks. Holder is subject, not necessarily sender or required co-signer. Other admitted transport still needs exact native route evidence. No VM/SC writer route, source-half state mutation or unsupported relay. |
| Plane/lifecycle/fences | A5672–5693, 5747–5749, 2691: exact native NORMAL, Active+OPEN for first transfer; positives SETUP only ready, SETUP_SEALED/OPEN, locally currentized REQUALIFYING, permitted closure WIND_DOWN only; deny active recovery fence, forbidden plane/lifecycle and missing/stale local prerequisites. Retain local F07, no invented all-shard writer prerequisite. |

### Proposed exact positive-decision authorization mapping to N (review required)

Do not allocate a second certificate format. Let `body` be §2 exact bytes,
`v` its decision_version, `p` the authenticated current predecessor
version (0 only with first-record proof), `prev` the exact final head
commitment or proved-first empty. Construct:
```
digest = H(B(K, U64(current_ceb_epoch), current_ceb_hash,
             current_dependency_hash, U64(p), prev, body))
nonce  = U64(p)
```
The digest preimage and nonce source are *proposed*, not selected by A
or implemented by N's `scopedNonceSources` (empty map at round 19).
Every expected field is derived or checked by the native owner, never
accepted from claimant assertions. Both decision kinds use:
N `scopedDecisionWriter` (experimental use=21), `scopedDirect` (phase=1),
kind `writer`, source `scopedCurrent` (0), request purpose exact role
string (CDA or FCA), locus=targetShard=actual holder shard, subject=K,
action=digest, owner=authenticated scope owner, payload=digest.
The scoped view binds subject/digest/CEB to exact current local view.
Signed certificate body from N `scopedAuthorityCertificate` and
`encodeCertificateBody` (17 fields, order preserved):

```
B("DRWA/CERTIFICATE_BODY/experimental1", D,
  "DRWA/SCOPED_AUTHORITY/experimental1", U64(1), role, scope, B(K),
  B(U32(21),U32(1),"writer",U32(0),role,U32(shard),U32(shard),digest,owner),
  digest, set_id, U64(set_version), set_hash,
  U64(set_predecessor_version), set_predecessor_hash,
  U64(not_before), U64(valid_until), U64(p))
```

This matches the existing grammar and maps the still-unselected nonce/
digest inputs; the **authority-set predecessor** (signed grammar fields 13 and 14, one-based) is not the holder-record predecessor bound
inside digest. Authority-set first version has empty set predecessor hash
and predecessor version 0; otherwise exact earlier set version/hash (N
`certificateContract.go`). Actual detached proof existing N wire grammar:
`B(set_id,set_hash,U64(set_version),U64(not_before),U64(valid_until),
 B(U64(signer_index)...),B(signature64...))`; outer certificate-set frame
contains only complete required slots in exact order. Set ID/scope/owner
are nonempty bounded native bytes, set hashes H32, signer indices ordered
unique and independently resolved, signatures exactly 64 bytes.
For emergency N uses its existing head/candidate digest, request use=EA
add or governed release respectively, exact Kr and current local view,
and exact prior restriction version/ID; proposed authoritative nonce
`U64(previous_version)` aligns with N `SP2-54_QUESTIONS.md` Q54.2 and
owner choice there, pending independent review of actual source. No
emergency inception certificate format or multi-set release reference
is authorized by this document.

Logical replay identity is class/T/W/exact version/predecessor within D;
the current predecessor may only advance once by native journal CAS.
Canonical successor permanently removes authority to execute that old
version; different key/class/token or different body changes digest.
An exact duplicate is authenticated and idempotent only under native
pending/final contract; a conflicting body or stale predecessor refuses.
**Guarantee: at most once per committed predecessor.** A rollback or
refusal can leave the committed predecessor unchanged. The same certificate
then remains usable while valid, if every current native check still passes;
no retained spent-on-attempt record exists. A5717–5718 requires the
submitter to obtain trustworthy canonical nonapplication/rejection evidence
before retrying; the native writer cannot infer that evidence from state,
and it is the submitter's duty (read-only investigation, no automatic
retry from timeout). H13 asks the owner to approve that guarantee or
require a separately specified persistent attempt-consumption design.
No actual public key, Ed25519 signature or authorizing certificate
is generated by this document; negative test-only binding vectors do
not claim verification of native crypto or permission.

## 5. First plain same-shard read-side contract

A1070–1114, 1092–1094, 2691, 4620–4654. At the *executing* header, every
read uses exact local token/holder and current CEB/profile; F(K) is
canonical-final, pending never positive. N `holderForwardFactors.go`
and `holderDestinationFactors.go` are read/composition predicates, not
record writers. Native holder B3 on both endpoints, marked exact epoch.
Source C2/C4 (may_send and !transfer_locked), C1 iff the CEB actually
requires source_must_remain_eligible. Destination C1/C3/C4
(may_hold, may_receive and !receive_locked); both independent D1 fresh
positive financial-crime; E1 exact holder source-send/destination-receive
bit absent in a current canonical-final head, or under H7 option A only,
the authenticated never-established proof checked at execution time.
H7 option B requires an explicit current head. Missing head by itself
is not proof of inactivity;
no HolderProfileState default or positive emergency marker. Positive
decisions from stale CEB, stale authority or old control epoch deny, and
revocations/expiry cannot be repaired by guardian changes.
Both endpoints resolved before any debit in this route; other A/B/D4/E1,
CEB/lifecycle/plane, native funds, journal, route and fee obligations
remain F6/other owners. No terminal-sink or refund exception applies
to this plain transfer. Current-epoch decisions do not carry over to
a successor CEB. A5587–5614: previous final remains authoritative until
a restrictive successor becomes canonical-final; no instant pre-finality
revocation claim.

## 6. Values needed from the owner and independent-review questions

All entries below are **value needed from the owner** unless listed as
already mandated. No value is inherited automatically from the existing
synthetic lifecycle overlay. Numerical suggestions are derived candidate
inputs for review, not new policy. N `docs/drwa/SYNTHETIC_PROFILE_PROPOSAL.toml`
records entry 154's 4000 ms round, 55 rounds/epoch, 149-round/596000 ms
common experimental certificate ceiling for other named classes, plus
4096 RecordBytes/2048 FieldBytes/5 members and a measured capacity
planning envelope. It explicitly does not admit holder purposes.
A1234–1244, 2843–2845, 2893–2896, 5611–5614, 5638, 7079–7091 require
exact finite schedule with type, unit, permitted range and update rule.

The separate [owner decision page](HOLDER_FORMATS_OWNER_DECISIONS.md)
supersedes the bundled questions and maps all review H1–H18 to individual
choices. First-transfer dependencies are first; other choices remain
open and their paths unsupported until decided and qualified.

The proposed eligibility maximum of 596,000 ms borrows Q2's certificate
ceiling (149 × 4,000 ms), not a measured decision lifetime.
The 220,000 ms clearance maximum borrows one synthetic epoch (55 ×
4,000 ms); clearance must be renewed within 220 seconds of writing.
With an immediately starting eligibility window the eligibility decision
must be renewed within 596 seconds (about ten minutes) of writing.
These intervals include time spent attaining finality; a shorter actual
window or late promotion can leave less usable time or none. Future-start
semantics are open under H8. Neither duration is a serviceability result.

Resource inputs remain separate from fixture limits: measure the complete
two-holder path (first CAS, selected first-head mechanism, signature
verification, writer/reserve, canonical promotion, rejected/retried
submissions, retained count/bytes, per-epoch write bounds and restart).
A5638, 5219–5235, 5715–5718, 7079–7091 require bounded supported
serviceability. An existing generic price or measurement is not proof
of holder-path capacity. Bind actual policy/evidence and current local
plane/fence owner before admitting the route; SP2-22/26/31/32/38/52/54/55/58/64/78
remain dependencies.

Candidate distinct parameter names (documentation labels, not installed
TOML fields or released CEB schema): `max_eligibility_decision_lifetime_ms`,
`max_clearance_lifetime` (milliseconds, existing A2572 name),
`max_holder_eligibility_certificate_lifetime_ms`,
`max_holder_financial_crime_certificate_lifetime_ms`,
`max_holder_emergency_initialize_certificate_lifetime_ms`,
`max_holder_emergency_add_certificate_lifetime_ms`,
`max_holder_emergency_release_certificate_lifetime_ms` (release outside
first-transfer scope). Each U64, positive bounded by the individually
approved ceiling, bound to exact CEB or admitted profile as specified in
the reviewed E.12/O-11 schedule; no absent-value default. Approval must
settle whether each is CEB-controlled (governed closed currentization)
or network-profile-controlled (qualified profile transition), plus
the exact resource and validity evidence. Do not apply an authority
policy update retroactively to a persisted head's interpretation.

Each question blocks only its dependent positive consumer. Preserve exact
current read-only refusal, no authorizing mock/default installation. No
new decision, emergency, first-record or certificate format freezes
until independent review and explicit owner approval (Q12/Q12.1).

## 7. Known-answer and rejection specimens (test-only)

Companion `holder-formats-vectors/vectors.json` contains literal hex,
decoded expectations or one named refusal for each specimen, including
the storage/logical keys, bodies, outer pending/final frame, transient
first-record proof descriptor and exact proposed scoped signed-body
bindings. `check_vectors.py` is a separate small Python 3 decoder and
predicate checker; it validates canonical bytes, widths, semantic
write/gate/CAS/binding rules against deliberately inert fixture
coordinates. It does not implement a writer, authenticated state
reader, native crypto, actual native transaction, membership/absence
proof or finality. In particular synthetic proof-premise truth values are
not admissible wire fields. No key or signature is generated. Fixture
values are test specimens, never owner-approved policy or protocol
evidence. These specimens retain the reviewed wallet-scoped direct
profile, single pending slot and start-based eligibility cap solely for
byte/predicate continuity; the future-start specimen exposes the
unresolved lifetime choice, not an approved scheduling permission.
The checker models N's existing emergency inception rules, not
the proposed first-active-head change. Retention inventory, committed
profile and preserved predecessor profile ID are explicit inert premises.
No unselected alternative's native implementation is claimed. Inspect
the expected refusal categories rather than treating
every byte-decodable record as a gate allow.

Run from this documentation directory:
```
python3 holder-formats-vectors/check_vectors.py
git diff --check
```

**Measured only on these literal inert byte specimens:** 268 cases
(49 successful format/predicate specimens and 219 expected refusals).
Largest accepted lengths (bytes): profile 13; eligibility 157;
financial-crime 135; emergency head 146; emergency candidate 294;
outer envelope 406; first-proof descriptor 539; key 132;
signed-body preimage 524; detached proof shape 310. These are lengths
of the fixtures, not maxima for native state, keys, network frame, actual
certificates, aggregate retention, evidence or gas. In particular the
first-proof descriptor does not contain the native local state read
proof and the signature-shaped bytes are inert. No claimed capacity or
time qualification follows. Exact O-11/E.22 measured real-holder
limits are still needed.

The first-transfer implementation still requires SP2-41/42/43 actual
writer, verified first proof, canonical promotion, current reader, and
F6 original native signed transaction owner; no production code changes.
