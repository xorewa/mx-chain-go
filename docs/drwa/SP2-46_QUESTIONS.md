# SP2-46 — owner decisions at the first value-carrier consumer

Base: node `31deb9a3dab28731b0fd0502866709218603b78a`. This is a component construction, not a selection of release wire formats, native transport, gas values, or an OPEN authorization.

The fixed requirement is one lawful value outcome of the entire admitted effect (§4.7.2, §§4.7.4–7, E.18, P04 and D18). A failed first application must not advance funding, remove the OpenEffect, publish an observation, or consume the canonical item as success. Restore using the actual native pending-result lifecycle, not a new application-level retry/outbox. Absence of proof is pending, not a terminal status.

## Q1 — AR-03 native carrier and sole value path

- A: adapt the actual native forward value carrier and the single native return, replacing (not duplicating) the ordinary value application for the regulated effect; prove the original transaction path is not independently applied.
- B: retain the original transaction as the sole plain-wallet carrier with a causally authenticated source-context witness available before credit; adapt native NFT/multi outputs and mediated paths separately.
- Recommendation: A where the pinned native route can demonstrate the exact whole-vector binding, sole native effect and ordinary compatibility; B only if the original-transaction witness is proven preferable and passes the same acceptance predicates. No route is admitted by either description alone. Explicit review of the selected mechanism per ESDTTransfer, ESDTNFTTransfer, MultiESDTNFTTransfer (including fungible legs), authorized transfer, administrative transfer/collection, receipt, refund and ACK is required. Same-shard atomic and terminal native burn remain local. SC holder/origin exclusions remain as approved.

## Q2 — canonical owner, first consumer and restoration

- A: consume the exact hash-covered native pending-result item at the qualified canonical boundary (§6.1); retain the actual item and its actual value/gas custody on a first-application failure, using native rollback/recovery; prove item identity across restart/checkpoint and restore only when the canonical prerequisites return.
- B: qualify a stronger compatible native recovery capability if the baseline cannot provide the required preservation and continuation, subject to explicit architecture disposition. No timeout or user resubmission is a substitute.
- Recommendation: A, consistent with B2/O-N6, conditional on source and localnet qualification of actual first consumption/rollback/filter/export/import and restoration. Keep OPEN closed where it is not proven. Required evidence includes three execution shards, each admitted forward carrier, full canonical receipt/refund, error/non-OK/snapshot/dispatch faults, actual native value and gas accounting, and duplicate delivery. The existing native result readers alone do not establish consumption, value custody, finality or durable progress.

## Q3 — retained pricing and completion interface

- A: reuse the existing SP2-79 retained funding records and isolated source, destination, maximum outcome, completion reserve, with route-specific schedule entries measured and bound to the authenticated value context by the actual native owner.
- B: an alternate source-supported native partition representation, with equivalent conservation, approved gas compatibility and Part B freeze.
- Recommendation: A subject to E.18.7's actual measured schedule and complete native route/beneficiary evidence. The model has no default prices, and a funding record is not actual gas credit or custody. Establish actual unused gas/refund behavior and isolated outcome/completion preservation for zero-native-gas, baseline error and mediated cases before activation. Confirm schedule identity representation and migration/recovery limits in Part B.

## Q4 — SP2-45 grant composition and exact replay proof

- A: the documented SP2-45 `sourceGrantHost.Apply/Ack` is the actual source-holder debit/ATES/TAES/OpenEffect owner. For an asynchronous effect, create the source record, funding admission and accumulator member in that same native journal. At return, the original owner borrows that journal for the SP2-46 completion interface; its canonical verifier derives the exact class, effect, token, complete context commitment, and destination result from the native authority, including for completed duplicates. Its Apply performs actual full original-holder refund where applicable, removes typed OpenEffect/TAES and advances ATES plus the canonical ACK; it neither finalizes GAS directly nor installs a second journal.
- B: prove another composition of the existing native source owner with equivalent atomic debit/terminal state/ACK and replay properties.
- Recommendation: A with F3's exact route/authority and source-grant questions resolved. No cross-shard grant/receipt/refund is fabricated for a same-shard atomic terminal action. The private SP2-46 component refuses unverified or unsettled provenance, retains the existing funding barrier, and removes the exact accumulator member only on completion; it does not itself authenticate the host or choose a native carrier. Verify and Open must be read-only. Apply must use the entire native write set of the borrowed operation, preserve native output and respect the retained completion budget. This interface does not authorize any new path.

## Component evidence boundary

The candidate adds only the private source completion join and whole destination-partition check. It is not installed in dispatch or ordinary token execution. The fixture tests use real account tries, funding, accumulator and existing rollback containment with synthetic native-owner result sentinels; the five route labels and settlement/refund outcome names are fixture inputs. They do not prove actual ESDT debits, credits, refund ownership, result transport or cross-shard recovery. The three-store test is journal/funding isolation, not a three-shard node qualification. Existing control carrier owners remain unchanged. No new custody, second value carrier, new outbox, timeout or semantic retry authority is created. D74.2 A's OPEN/quiescence hold is unchanged.

## Owner disposition, 1 December 2026 (F2)

46-Q1 A selects the original native forward and single return; 46-Q2 A
selects the original pending item and native restoration; 46-Q3 A selects
retained source/destination/maximum-outcome/completion funding; F06-4 +
46-Q4 selects A only for routes with exact replay, price and driver proof.
The existing private completion component is the selected composition, but
is not proof of any complete native carrier. Q3i A requires measured five-part
charges, not the fixture inputs above. No unqualified route may admit
execution. See SP2_VALUE_DECIDED.md.
