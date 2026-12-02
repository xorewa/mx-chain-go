# SP2-45 — F06/A01 admission decisions and native composition

Producer F3; exact starting node 31deb9a3dab28731b0fd0502866709218603b78a.
This is an engineering hand-off and owner question set, not an amendment,
production parameter schedule, ingress or admission. Owner entry 60 authorizes
independent engineering only. No existing dependency is treated as completed.

## Fixed (not an owner choice)

Part A 1663–1696, 4776–4825, 5541–5561, E.15 (10299–10379),
F.2 11039, F.5 11158, IA-03 11106; Plan 498/624; tracker 71:

- Arming a shard action is an authenticated metachain GAS start, co-committed
  with its exact immutable projection. E is the arm-header millisecond time
  plus the admitted network/class-bound lifetime (or earlier lawful
  action-specific bound). Expiry is not selected by a submitter.
- Debit is permitted strictly before E at the evaluated **source-holder**
  header, with all independent current checks and ATES absent and the exact
  one-use grant open. Debit and CONSUMED, native ATES and any OpenEffect
  co-commit. At/after E no new debit; an UNUSED(EXPIRED) requires canonical
  exact non-consumption **and** closure that excludes subsequent consumption.
  STALE_BINDING needs its distinct current evidence. Neither disappearance
  of evidence nor time alone proves either reason.
- Late STARTED/UNUSED observation is a read of the exact retained source
  fact, bound to independently admitted native canonical context. CONSUMED
  is not proof of SETTLED, REFUNDED, TERMINAL or EXECUTED. A01 selects no
  blanket destination-age deadline; real destination admission still checks
  every applicable current predicate. Native success/return, its completion
  and funding are distinct, and expiry cannot delete pending obligations.
- D74.2 A remains in force: shard quiescence stays refused until complete
  value-effect maintenance is demonstrated. No initialized zero or lack
  of a writer is a substitute for truthful completeness. Ordinary paths
  must remain upstream; no runtime switch has been enabled by this work.

## Decisions for the owner

| ID | Exact question and source | Options | Recommendation |
|---|---|---|---|
| F06-1 (D63.1 follow-through, not reopening) | What measured network maximum and class minimum/maximum projection lifetime, in consensus milliseconds, are admitted for each applicable armed shard action in the owner-approved parameter schedule? A1665–1668, E.15.3/.7, O-11, owner answer 63.1 A. | A: approve only a measured per-class proposal within the admitted network maximum, including each supported earlier bound. B: retain the class as unadmitted pending that measurement and explicit approval. | A once evidence and exact values are supplied; otherwise B. No number in this change is an admitted value. |
| F06-2 | Which construction supplies canonical-final, exact source projection and non-consumption evidence to the actual source owner (A1671–1696, 4813–4825, 5546–5556, E.15.5, IA-03, SP2-22)? | A: reuse the native S/H/M/B canonical reader and owner-derived exact source state/ATES commitments, with closure serialized by the lawful source writer; prove provenance, applicability and ordering. B: where the existing native proof route is demonstrated inadequate, approve a separately reviewed bounded canonical evidence item and its actual producer/consumer with the same invariants. No proof from elapsed time, missing ACK, or self-reported record. | A if independently demonstrated on the admitted route; B only on demonstrated gap. The read-only source grant observer is built, but is not the missing producer or closure authority. |
| F06-3 | Which reviewed exact action-class/phase projection and writer bindings shall the production GAS owner admit (tracker P1/P3/P5, A1663–1696, owner 9c/55/63.2)? | A: admit the exact class-specific mapping proved by SP2-27/38 and SP2-78, preserving owner 9c's already-approved cells and all independent current checks; reject only unselected cells. B: retain the unselected class/phase as refused until its owning mapping is approved. | A only for the completed reviewed mapping. Do not infer the remaining cells or alter the adopted ones. |
| F06-4 | Which exact value-effect and ACK composition, including retained pricing/trigger evidence, is to be admitted with SP2-46 (A4813–4825, 5546–5561, E.15.5, D18, D25, D74.2 A, G06.04)? | A: use the demonstrated native same-shard atomic debit/credit/terminal ATES and cross-shard debit/pending ATES/OpenEffect, with one actual authenticated native terminal success/return outcome, retained funding and same-journal exact accumulator maintenance. Approve its action/profile-specific bindings and measured price/driver inputs through the owning rows. B: retain unsupported route forms refused and the quiescence HOLD until that demonstration. | A when complete, otherwise B; do not use a gas callback, source STARTED, or clock as completion. No new deadline proposed. |

F06-3 and F06-4 request review of the actual unresolved constructions/inputs,
not a new policy selection where Part A already fixes the outcome. Any
production formats or numerical values need their separate approved schedule.
The earlier decision 9c on PA proposal/unsigned drive for administrative
transfer is retained, not re-asked. D63.1 A already commissions the
measurements; the numerical schedule is the remaining owner-only input.

## Delivered interface and owning boundaries

The existing source owner (`sourceGrantRecords`) retains private experimental
record state in the source shard's AccountDB and uses the existing exclusive
rollback/header lease. `projectionExpiryForClass` and
`projectionLifetimeBounds` derive the typed bound from explicitly provided
network/class parameters; no source/destination authority is granted.
`ConvergenceHost.readSourceGrantOutcome` reuses
`ReadFinalItem` (actual native canonical reader and executing metachain
block source) for the exact key and projection selected by the GAS owner.
It decodes the **same** record format as the source writer and returns
OPEN, CONSUMED or CLOSED_UNUSED with retained reason/effect and origin
identity only. It writes nothing, exposes no RPC/transaction and adds no
deadline. Missing evidence is refusal; callers must preserve pending.

| Contract bound to actual owner | Row/interface |
|---|---|
| Exact canonical-final local projection of already IN_PROGRESS GAS, action scope, authenticated native source locale, activation/history | SP2-22 + GAS owner SP2-38: `sourceGrantHost.VerifyProjection(projection,evidence)`; producer of the frozen projection consumed by `install`; meta arm uses `projectionExpiryForClass` in the start journal. |
| Explicit permanent permission/retention admission, full current authority and effect predicates | SP2-27, SP2-78, SP2-29, GAS owner: `ValidateAdmission`, `ValidateConsume`. The check cannot become authorization from an elapsed deadline or a detached boolean. |
| Canonical exact non-consumption with protocol-serialized durable closure, not absence alone | SP2-22 + source owner SP2-45/46: `VerifyUnused(projection,reason,evidence)` plus owner `closeUnused` under the exclusive native journal. Metachain independently consumes the canonical retained state through the new read-only observer, with exact frozen GAS expectation. |
| The actual source and destination native value operation and exact terminal mapping | SP2-46 and relevant SP2-42: `sourceGrantHost.Apply(projection)` supplies the exact effect identity and complete VM output; co-commits native debit, ATES and OpenEffect appropriately. The return/terminal owner consumes the genuine terminal ATES evidence, not the source grant observer. |
| Exact ACK and retry/closure/funding | SP2-79/46: `sourceGrantHost.Ack(projection,status,reason,effect,output)` uses retained `CarrierFunding` admission/outcome/redrive only with actual native route identity and prices; `OpenEffects.Add/Remove` in effect-opening/terminal journal. G06.04 requires durable carrier/ACK/restoration across the actual admitted route. |
| Current header and context ownership | SP2-24: existing `HeaderTimeSource` on the same AccountsAdapter and exact source locus; D11.2 query context never a permission. |

No generic source debit or terminal writer was fabricated from a test host.
In particular, the new observation of CLOSED_UNUSED records is not enough
to authorize this uninstalled host, and the canonical result reader alone
cannot choose a lawfully admissible production source. The factory retains
its existing independent gates. Existing product source nodes have no call
site constructing sourceGrantRecords or installing the regulated route;
no change to that deployment behavior is implied by this hand-off.

## Qualification boundary and carried obligations

The existing source component's tests, including the earlier integrated
Lane T reorganisation tests, cover adjacent/equal boundaries, missing/replaced
time, single-use ordering/concurrency/restart, durable closure and redrive.
The new tests add typed lifetime profile/bounds and read of real committed
source-grant records via native account/data-trie proofs, existing synthetic
canonical header/proof fixture, all three execution shards, late observation
and reconstruction of the metachain reader. These deliberately do not
claim actual native regulated ATES or network replication: the current
source fixture's debit is a native balance stand-in. No production candidate
may count these as successful cross-shard settlement. Localnet observations,
once the proper route is admitted, are: (1) exact source grant admission
and E−1/E/E+1 source result/fee/state, (2) final proof of CLOSED_UNUSED
and refused later new debit or final consumed effect, (3) actual delayed
native success/return and final terminal record/funding on every applicable
shard, with ordinary differential and rollback/restart evidence.

Carried T39/T37/C6 exact semantic time/non-consumption: retained source
owner + bounded derivation + canonical observation. T14/NATIVE and T21/GAS,
T21/NATIVE, T40/EXISTING-22 and G06.04: the owner contracts above retain
their exact native/authority/canonical/transport/funding and independent
batch dependencies; no part is credited solely through this component.
P1/P3/P5: unknown class mandates remain refused by the existing admission
gate; no new ingress or nonce allocator. Unavailable pending duties do
not become elapsed-time abandonment. No unsupported workflow or owner
acceptance claimed.

## Owner disposition, 1 December 2026 (F2)

The owner selected F06-1 A (measured and separately admitted class/network
limits, including earlier lawful bounds); F06-2 A (native final history and
exact source owner); F06-3 A (reviewed class-specific mapping, preserving
approved cells; production/later); and F06-4 + 46-Q4 A only for qualified
routes. The options above are retained as historical rationale, not pending
choices. Exact values, class mappings, the installed producer/closure owner
and actual source/result driver evidence remain required. No new admission
or runtime price is implied. See SP2_VALUE_DECIDED.md.
