# SP2-72 ballot: PB-02 OPEN redemption (synthetic only)

**Proposal for independent review, not native admission or amendment.** Round 23 base `9f64602a683b44b11bfcdbc846d9a1de78ad6ebc`. Owner entries 205/253/254/255/258, entry 54 O4/O5, entry 244 O1-A/O2-B/O3-C; positive admission remains closed and entry-205 runtime digests HOLD.

A §4.5.1 L3069–3098, E.9, F.1 L11011, F.6 L11178, Plan L438/L630 and tracker L59/L109 require per-programme OPEN-redemption acceptance, exact no-resale control and full claim fulfilment before burn. Do not use WIND_DOWN as a substitute, change another programme's mode or repurpose emergency scopes, reserve balances, create a ledger/escrow or invent a new native boolean. Existing ordinary transfers into origin are not proof of a redemption. Payout, collection and canonical burn are distinct.

## PB02-A/B: one disposition

**A — conditional design direction:** preserve the reviewed SP2-48 whole-origin controller candidate only for a programme already using authorization-mediated transfer, with exact current scope/origin/CEB and authoritative complete issuer/administrative control. The existing `openRedemptionControl.go` detached contract and `TestF2SP248PB02*` tests are the interface and qualification basis, not a deployed exclusive controller. Competent programme controllers must prove exclusive durable admission across all relevant issuers, exact bounded authoritative inventories and canonical evidence of outstanding work, no duplicate payout/burn and fail-closed restart. Per-programme O-04 acceptance subsequently binds the supported construction, scope, approvers, independent evidence and invalidation; O-05 governs method-specific payment finality and reversal. No choice of new native representation or production workflow follows.

**B (recommended current disposition) — do not admit any OPEN redemption workflow.** This is the present six-programme design boundary; preserve A as the exact candidate, not an accepted workflow. Reassess A per programme when its actual supplier evidence is available; no engineering waiver. No actual owner-approved O-04/PB-02 acceptance record, all-authority durable controller, complete independent canonical inventory or payment/claim policy evidence is supplied on this base.

| Programme | Fixed closure plan (S03 and SP2-48 entry 244 table) | Current OPEN redemption disposition |
|---|---|---|
| P1 | burn-and-retire | NOT_ADMITTED (candidate only) |
| P2 | preserve-and-close | NOT_OFFERED |
| P3 | burn-and-retire | NOT_OFFERED |
| P4 | preserve-and-close | NOT_OFFERED |
| P5 | burn-and-retire | NOT_OFFERED |
| P6 | preserve-and-close | NOT_OFFERED |

The qualification tests supply labelled synthetic observations to the existing checker, not actual evidence sufficient for A. Require independently reviewed all-path and restart cases before changing B: authoritative current acceptance, exact subject and cycle, durable exclusive control, inclusive validity bound, unsettled outgoing obligations and ambiguity, claim attribution/full fulfilment, cancellation/restart/recovery and all required native controls. No actual payment or token transactions.

**Accountable inputs:** SP2-48 owns full no-resale and classification construction; SP2-49/44/45/46/53 own native supply, transfer and administrative original canonical effects and evidence; SP2-05/06 own programme claim/unit/ownership and settlement dispositions. SP2-22 supplies native source/locality history and final outcome; SP2-67 measures bounded work. Platform programme owner/competent policy owners supply authoritative issuer-control and O-04/O-05 acceptance, external policy truth and provider responsibility. SP2-72 composes the proposal and requests independent review/owner selection; it cannot establish the missing facts by setting a fixture boolean. This HOLD is not approval of the row as complete or architecture freeze.
