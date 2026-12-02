# SP2-55 — programme recovery

Base 0b2d2705db4f6b39bb54279b1903783f9cc9a768. Tracker L94; Plan L460/L570; Part A §3.4 (especially A1544–1566, A1790–1886), §4.10, A2805, A6326–6328, C.4 S12 A8387. Technical-root succession is separate.

## Before construction

- D03: protectedAdmission.go:34–99,124–292,294–342,384–425; one bounded ActiveGovernedActionSet and synthetic scoped certificates, flat non-overlap, byte share; not a recovery effect or proof of availability.
- GAS: governedActionRecords.go:483–575,581–735,751–835; immutable action, current authorization, time/start and aggregate. No recovery terminal writer.
- CEB: genesisCEB.go:38–204, cebDecoder.go:24–68; real immutable local body, bundle and dependencies; recovery cannot change unrelated semantics.
- Closed CEB owner: requalificationRecords.go:250–394,427–507,509–622,757–795,986–1131; reservation, exact currentization, G3 and Q11 reads; no programme-recovery writer or retirement handoff.
- G3: convergenceFamilies.go:18–49; recovery CEB and rebind fence families exist but no native producer. lifecycleSeal.go:44–49,219–243 has irreversible lifecycle seal; no terminal attestation owner.
- Q11: setupOpenFence.go:10–84 reads explicit current facts; holderDecisionAdmission.go:127–134,466–472 requires local fence, terminal seal remains stricter. No complete production recovery fence binding.

## Decisions

| Question | Options and recommendation |
|---|---|
| 55-Q1 | A: review exact distinct PA-loss, PR-loss and combined-loss class allocations and unavailable-role → pinned CEB purpose/claim/constitution mapping, current proposer/start and driver mandates, longest timelock, successor proof and independent authority floor; B: keep route closed. Recommend A with the actual D01 loss/possession producer, not a caller-selected role. |
| 55-Q2 | A: qualify D03's existing flat protected share, actual bounded recovery capacity/bytes/funding and class table, pre-established alternatives and hostile occupancy; B: no positive recovery admission. Recommend A; no new eviction or nested capacity. |
| 55-Q3 | A: approve exact recovery phase lineage, native replica/finality/zero-effect producer and all-shard ACK/work budget, plus current-only dependency and frozen semantic cross-check; B: leave native path unwired. Recommend A. Epoch nonreuse follows 52-Q7, not a separate allocator. |
| 55-Q4 | A: qualify exact prior closed-action/retirement entitlement successor binding and resume through the then-current PA under existing rule 10 or §4.9.1, as applicable; B: leave consumers closed. Recommend A with immutable predecessor and no resurrection of cancelled or superseded resume. Recovery itself never resumes or restores seal. |
| 55-Q5 | A: bind fence to every new closure-effect and positive decision owner, independently preserving refunds, terminal seal and additive restriction predicates, with exact current terminal attestation producer and all-shard common seal/root, supply/position evidence and final terminal singleton; B: keep positive consumers closed. Recommend A. No attestation inferred from CEB/ACK alone. |
| 55-Q6 | A: qualify exact applicable plane/incident/recovery policy and fixed-target remaining work; B: only experiment under NORMAL; preserve active fence on refusal. Recommend B until A admitted. |

All class and phase encodings, role-purpose map, numbers and external proofs in the private experiment are qualification inputs. No production registration, loss detector, native role/authority installer or transport is implied. Recovery cannot author positive compliance or value, replace unrelated roles, reduce the D03 or time/authority floor, or change terminal semantics. Terminal refresh consumes fresh canonical evidence; the full retirement commit and its accounting remain their owner's duty.

## Conditional implementation

The three distinct experiment class allocations consume D03's actual protected
admission and actual GAS start-time execution-floor certificates. The shared
SP2-52 proposal-time high-water reservation binds the immutable target to that
exact GAS. The recovery CEB structurally replaces only those named authority
references; all other fields, including frozen terminal semantics, sink,
dependencies, policies and supply/admin state, are identical in this
conservative experiment. No authority replaces itself, and no installed but
non-current successor authorizes a step. Loss and possession premises, exact
current authority body interpretation, longest time and scoped driver remain
mandatory host predicates pending Q1.

Start atomically closes an ordinary lineage or leaves irreversible wind-down
unchanged. Exact pre-existing requalification lineage is retained byte-for-byte
and its terminal GAS is checked before subordinate recovery. Full configured
shard fences and G3 COMPLETE parent receipts, actual prepared body, local
dependency verification and atomic CEB/LRC currentization precede fence
clearance. Local admission remains conservatively fenced through clear-ACK
completion. Sequential recovery retains the previous head. Missing head or
stale current binding never means inactive. Q11 also keeps the independent
prepared-owner and all root checks. An existing cancelled entitlement remains
cancelled. Its successor-aware continuation, and fresh setup-generation and
current-PA consumption, require Q4/Q5; no automatic reopen or seal restoration.
A fresh terminal-attestation receipt may be consumed only after sealed recovery
completion, exact current binding and the actual all-shard terminal phase;
the native attestation and retirement owner must establish its independent
seal, terminal semantics, supply/position, finality and active-set conditions
(Q5). The synthetic fixture does not prove those external facts or admit a
terminal commit.
