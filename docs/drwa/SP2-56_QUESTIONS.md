# SP2-56 — required owner inputs (synthetic qualification)

Base: 2cdea451f9354a8f87369a8d0b8fd1afe9f878f2. Tracker row SP2-56 notes,
owner rulings 2026-11-05 R04 and R04/R06 carry, Plan L460/L570, Part A
L1225–1235, L1405–1442, L1764–1783, L1888–1909, D15 L11153, and ledger
L38 option B. The R04 carry explicitly chooses **no** roster, threshold,
cold condition, format or schedule. R05 remains OPEN under SP2-72. The
following choices are not allocated by this branch. No synthetic authority
is loaded into production or authorized on any network.

| Owner question | Options and recommendation |
|---|---|
| **R04-A — exact technical constitution.** Which independently controlled current and successor synthetic rosters, thresholds, required cold members/conditions, and corresponding concrete native proof/body limits apply to DrwaAuthAdmin, Recovery Authority and Network Governance? | A: provide a reviewed per-lineage, per-ceremony configuration that preserves the technical threshold and independent approval rules, with distinct successor proof and explicitly qualified loss conditions. B: no positive root ceremony until provided. Recommend A for isolated localnet qualification; do not copy the programme threshold/floor or create an extra recovery key. Real rosters/custody remain separate. |
| **R04-B — time and retained record formats.** Which exact rotation/recovery GAS purpose/nonce, timelock start/expiry schedule, authority version, fence, target-body, current-pointer, per-shard ACK, terminal and initial-state schemas/record bounds are adopted? | A: reuse reviewed existing bounded native authority/G3/GAS types where their exact binding and scope fit, with an explicit technical schema/namespace and canonical finality/replay proof. B: distinct reviewed bounded root-specific schema where existing types cannot express the obligations; keep the affected path closed until selected. Recommend A subject to a field/identity proof, not reuse of the programme threshold or a new wire default. Values absent in the carry remain unallocated. |
| **M39/R05 — localnet release authority and NG consent.** Which distinct synthetic release/adoption authority, exact current-NG consent rule, adoption proof/validator set, release fixed transition, activation epoch and custody/public provenance are approved for the isolated localnet? | A: supply a separately authorized localnet-only synthetic representation of the competent base-chain release/adopter, exact reviewed transition and independent current-NG consent as selected by owner, native adoption/epoch verification and bounded fixed-transition installer, followed by the full DRWA root fence. B: leave NG positive succession closed until those inputs are provided. Recommend A only in the localnet profile after evidence approval; never L38 alternative A, target self-appointment, a signature by NG alone, arbitrary governance event, or production use of a synthetic authority. The real constitutional authority remains R05/SP2-72. |
| **Q11 — authoritative current snapshot and applicable lineages.** For initial OPEN, what exact profile-derived lineage set and canonical current root/fence reader/initial record bind to the token's current CEB, and how is proven absence represented? | A: explicit authenticated initial no-active-fence record at the owning root initialization plus current pointer and complete applicable lineage set; B: authoritative canonical nonexistence proof with explicit current pointer and complete applicability, never absence of an unimplemented key; C: refuse until proved. Recommend A (or B only with reviewed canonical nonexistence and authoritative initialization proof). This is the root _portion_ of Q11 only: the other owner rows' prepared-owner and recovery-fence predicates remain mandatory. No default lineage set or root read on ordinary token paths. |

The logical requirements, phase barriers and root-specific Q11 checks are
implemented as unwired read-only Go components. Root lineage, mode and phase
enums describe in-memory observations, not consensus encoding. No canonical
record writer, certificate verifier, native release installer, cross-shard
transport or OPEN factory registration is inferred from these questions.
A positive response of a logical component is not an authorization or
localnet acceptance. The actual canonical owner must perform the read and
verify finality/binding, and the native route must still enforce every
independent guard. No tracker/approved document changes.
