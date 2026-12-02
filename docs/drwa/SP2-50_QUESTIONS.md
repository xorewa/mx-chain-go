# SP2-50 — value routes, native evidence and owner choices

Exact parent: node `75b5f53cef0b220c41a0b5e681cfde02c9b38e85`. Scope: Plan L456, Part A C.4 S8 L8383, D12 L11150, §§4.6–4.7, holder factors and §6.1. Q14 recommends a first synthetic same-shard gated-direct route, not admission of a new dispatcher or waiver of other mandatory routes.

## Existing code at the pinned parent

| Location | Actual scope |
|---|---|
| `process/drwa/nativeClassification.go:607,650–682`; `process/smartContract/hooks/drwaBuiltInAdmission.go:46–50` | Public hook invokes the real native identifier parse before effects, returns known ordinary calls to stock dispatch, refuses regulated identifiers without their admitted route. |
| `process/drwa/routeAdmission.go:23–98,109–150,154–238` | Private guarded native factory/parse/run seam for the three transfer built-ins; same-original-operation position join. Does not install a route or select a policy. |
| `process/drwa/routePositionWrite.go:37–105,120–137` | Same-shard, single-regulated-identifier preserve-position accounting, repeated native legs, expected deltas and actual post-execution balance verification. Mixed ordinary legs and non-preserve profiles not represented by this join. |
| `process/drwa/currentLifecycle.go:116–end`; `setupLocalState.go:223–end` | Exact local membership, current CEB/dependencies, evaluated-header lease, activation and lifecycle, initialized supply/position state under the original journal. Actual canonical readers and their qualified host remain required. |
| `process/drwa/holderDecisionAdmission.go:33–67,100–165`; `pendingFinalRecords.go:121–137` | Holder key/admission contracts and exact final-head reader. No admitted transfer decision-body decoder, complete canonical forward policy or current profile/plane/fence/emergency host at this base. The separate F1 Q14 logical-factor construction is a dependency, not copied or deemed installed. |
| `process/transaction/leaseOriginalAuthentication.go:67–156`; `nativeValidationReceipt.go:73–83,145–end` | Actual native signature recheck on exact original bytes under configured providers; receipt discriminator restricted to the existing lease operations. Neither is a complete shard transfer transaction/fee/guardian-state owner. |
| `process/drwa/transferAuthorization.go:12–19,108–end` | Exact experimental authorization certificate verifier; no native authorized-transfer builtin/nonce/TAES composition installed. |
| `process/drwa/valueEffectCompletion.go:43,65–end` | SP2-46's private completion/funding/accumulator join. Not an admitted value carrier or full native outcome/restoration implementation. |

## Q50.1 — first current holder policy and profile

- A: use the exact selected current CEB/profile decoder, holder control-epoch/account-profile readers, canonical final eligibility/financial crime decision decoders (F1 Q14 logical factors), D4/reconciliation, plane, Recovery Rebind Fence and token/holder E1 restriction reader in the same native operation.
- B: keep the regulated route refused until the corresponding owners can prove a different compatible composition.
- Recommendation: A, initially synthetic preserve-and-close fungible, plain same-shard signed EOA route. Source C2/C4, C1 only if selected, both sides D1, destination C1/C3/C4, every applicable A/B/D4/E1 and profile/CEB capability; inclusive windows. Approve actual body versions, exact result/import currentness, M-07 ownership, M-13 custody/client reliance, M-15 migration history and M-54 aggregate all-path concurrency policy or independently reviewed synthetic oracle, including applicable D31 merge/split and pending effect behavior. No implied programme-wide defaults or legal/provider record.

## Q50.2 — native authentication, outer owner and public gas

- A: bind a complete shard native transaction owner with actual original sender/nonce/current guardian, fee validation and charging, exact direct VM input and original B journal. For the bounded non-relayed FT shape, reuse the native original-signature primitive only with its omitted state/epoch/fee checks supplied by that actual owner; determine the accepted original/receipt transport and production provider binding separately. Resolve public shape price from the authoritative schedule and CEB/mode; retain the same bounded charge on private-factor allow/deny and the selected ordinary denial convention. Prove native fee, gas refunds, state/access output, exact retry/rollback and no ordinary change.
- B: qualify an alternate native transaction owner using the actual full-validation observation and equivalent execution binding, not a caller bool, cached signature or detached identity.
- Recommendation: A conditional on precise shard owner integration/economic evidence, not transfer of the metachain lease's authority or a second transaction dispatcher. There is no approved price by this construction. Define price/denial at every public activation/lifecycle/shape refusal boundary. The component returns the public charge for a qualified current shape and subtracts it before underlying work; outer fee accounting on denied regulated transactions is not installed. Relayed-v3 remains an explicit separate owner decision/proof (O-T1/T7/T8); no relayer becomes the source holder.

## Q50.3 — remaining route/family/mode and full accounting matrix

- A: reuse the real native parse/guard/accounting join per FT, NFT/SFT/Meta and dynamic family; use exact public shape prices and actual current holder/CEB factors, including burn-and-retire profile where there is no preserve tree. Extend this join to an admitted whole ordered mixed vector (ordinary tokens and native EGLD where supported; at most one regulated identifier) with every ordinary effect and protected position delta co-journaled. For same-shard authorization-mediated, use the existing certificate verifier with exact holder-signed input and initialized durable monotonic authorization nonce consumed atomically; no invented terminal TAES. Qualify collection purpose and D06 only through its owning route. For cross-shard, compose SP2-46's original-owner outcome and actual retained funding with the selected AR-03 sole value carrier and exact native completion; no synthetic receipt/refund or second value path.
- B: keep each route whose activation, native continuation, family/profile shape or actual fee/nonce/position/settlement owner has not been proven closed. A different admitted carrier/design requires explicit affected-scope disposition.
- Recommendation: A route by route, with the native gate's single authoritative normalize/result and actual profile selection; use B for all unselected cases. Explicit first-use legal/provider programme decisions O-T5/T7/T8/T9 and O-L4/L5, exact payment/custody and first receipt, and upstream compatibility remain prerequisites. Neither an ordinary app contract's existence nor a receipt/payment label grants contract-controlled regulated custody or settlement authority.

## Candidate evidence boundary

The private new `directHolderRoute.go` construction joins the existing header/current-lifecycle read and real native transaction signature primitive to the exact signed FT input, final holder-head reads, D12 account-address/code checks, public gate cost guard, existing atomic native position operation and read-only owning-policy interface. It does not implement a new decision codec, native prelude or current restriction writer, and does not install a product route. Tests use real crypto / account trie / native FT execution and preserved position leaves, with synthetic canonical head bodies, price and owner policy/prelude; there is no production provenance or full regulated outer fee qualification claim. Ordinary differential uses untouched stock native builtin transfers (including the application-contract call shape) and the real native transaction processor/fee accumulator with and without the existing classifier hook; same return/error, real fee and developer fee, token balances and native root for both ordinary success and refusal. No ordinary path is changed. OPEN remains closed.

## Owner disposition, 1 December 2026 (F2)

Q14 + Q50.1 A selects the first plain signed same-shard fungible transfer
with preserve-and-close and exact current holder rules; Q50.2 A selects the
complete original native transaction and fee owner; Q50.3 A is route-by-route
with B for unsupported routes. The component's private admission and native
position join remain the selected initial shape. Its fixture fee/prelude and
final-head policy are not substitutes for the selected owners; the installed
node must continue refusing the regulated route until those owners are
qualified. See SP2_VALUE_DECIDED.md.
