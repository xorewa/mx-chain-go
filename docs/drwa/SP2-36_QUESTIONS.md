# SP2-36 — creator handover and terminal stop

Engineering continuation of the published SP2-36 components; not row acceptance.
Sources: approved architecture E.13.3–E.13.6, E.14 (F05/E09), and the
F3 gate-10 worklist. SP2-32, SP2-35, T15 and T19 are not presumed admitted.

## Concrete component boundary

The native metachain shared manager methods implement replacement and stop
in `vm/systemSmartContracts/drwaManager.go`. The protected destination
already carries the exact native transfer and changes the origin in the
same journal step (`process/drwa/adminEffectDestination.go`,
`supplyOriginReplacement.go`). Terminal stop uses the native unset-role
leg plus the metachain native permanent stop/re-grant guard. The new local
successor check reads actual code hash and native staged code at first
application; an earlier binding does not waive this local F05 factor.
It does not assert custody permission, key control or canonical evidence.

The existing family qualification is component evidence, with test-only
binding, header, authority and prices. No new public endpoint, authority,
gas default, storage schema, or change to ordinary ESDT dispatch is selected.

## Admission questions — HOLD until resolved

| ID | Exact missing input / decision | Consequence |
|---|---|---|
| SP2-36-Q1 (32-3; F02/F03, F05) | Which admitted governed action and certificate purpose, current CEB/requalification state, immutable profile digest and owning-shard suitability/control/custody proof authorize the exact creator replacement or terminal stop at each required stage? Confirm the exact transition and recovery/terminal profile for both cases, not the public native operation. | Private native manager methods exist but must not be exposed or installed as a generic authority. |
| SP2-36-Q2 (T15/T19; SP2-32/35) | Supply the admitted protected-child root decoder, bounded canonical locator/retention and native reader factory inputs for processing/proposal/recovery, and current binding/phase source and actual retained work prices for the protected admin leg. | The current processing factory installs registration genesis binding only, not a complete active binding or supply-origin owner. The existing store factory does not install the protected-child checkpoint owner. Do not substitute a test fixture or the record byte limit for the selected resource profile. |
| SP2-36-Q3 (SP2-32/35/37/38) | Supply the admitted closure path for metachain manager mutation, canonical applied leg/ACK, complete writer fence, closed transition and all-origin convergence/resumption; identify actual permitted recovery when a previous step is irrevocable. | No production handover or irreversible stop can be asserted complete after a local positive effect. |

The terminal exceptions and custody policy stay unchanged. The local check is
not a terminal-stop attendance condition; no new guardian predicate is added.
