# SP2-49 — existing implementation and decided admission options

Base: 7a0d7395a8dd0a59c2ae8ca41b72b9185049d8cd. Tracker L88 (including carries), Plan L564, Architecture A6281–6291 and C.4 L8382. This is a private experimental construction, not workflow admission. Owner entry 22 (answer 29 November 02:44 IST) holds production admission pending applicable SP2-38/SP2-48 obligations; synthetic reference matrices are not programme policies.

## Owner decisions (1 December 2026, entries 154–157)

| Row | Disposition |
|---|---|
| Q13 | A first (synthetic initial route only); keep ordinary decrease and terminal obligations, no standalone mint permission. |
| 49-Q1 | A through SP2-48 after acceptance, otherwise B. Current financial-crime clearance is mandatory for both ordinary directions; the synthetic table is no competent programme approval. |
| 49-Q2 | A: keep the experimental exact P05 body, origin/action and authoritative SupplyState nonce in the independently current PA/SA approvals; independent review and native ingress still required. |
| 49-Q3 | A for later terminal route, not initial OPEN: shared internal burn with authenticated fee submitter and verified origin debit/role; native adapter remains absent. |
| 49-Q4 amount / Q7 | Positive width A for synthetic qualification; B zero initialization only. Optional pinned PositiveAmountBytes remains unset pending reviewed measurement. No positive authorization or production default follows. |
| 49-Q4 remaining | A: reviewed exact current CEB metadata/payload proof and measured limits. Synthetic observations are not that producer, so native consumer stays closed. |
| 49-Q5 | A: exact reviewed owners' proofs, including origin-state proof even if cap absent. Missing native current owner, fulfilment and applicable transport/closure evidence; no native admission. |

## Inventory before construction (locations at the base)

| Requirement | Existing implementation / qualification | Boundary |
|---|---|---|
| Origin and initialization | setupInitialization.go:50–end; setupLocalState.go:223–end; currentLifecycle.go:116–end; factory/processing/drwaSetup.go | Current local CEB, explicit zero records, immutable origin locus; no authority inferred from existence. |
| Native effect, origin and journal | supplyNativeOperation.go:44–87, 110–158, 160–310; supplyNativeWrite.go:34–177 | Real local primitives and normalized effect, original journal, same origin debit/credit. No installed P05 protected dispatcher; bare operation is not sufficient. |
| Caps, replay and nonce children | supplyAccounting.go:30–end; supplyNativeWrite.go:34–147; supplyOriginReplacement.go:62–end | Exact cumulative/live arithmetic, non-refilling cap, before-effect action nonce, per-nonce child and creator predecessor. F02/F03 continuity remains independently required. |
| Positions | supplyNativeWrite.go:149–end; setupLocalState.go:231–end; routePositionWrite.go | Same-journal native balance leaf, tracked total, version/roots; no global hot-path supply sum. |
| C-N3 | supplyPolicyAccounting.go:18–end; authorityConstitution.go:590–605; certificateContract.go:138–end | Detached direction/factor/disposal and PB-02 arithmetic; terminal P13 certificate rule and generic exact certificate verifier. No ordinary direction admission owner, no selected C-N3 representation. |
| Closure / origin evidence | supplyEvidence.go:43–end; factory/processing/drwaFinalityImport.go | Generic canonical evidence writer/verifier, not a qualified closure producer. T40 remains applicable. |
| Ordinary upstream differential | qual_drwa_supply_native_families_test.go:36–333 | All seven family seams, unregulated classification and exact native outputs/roots/errors, including global burn. |
| Existing native and accounting tests | qual_drwa_owned_supply_write_test.go:196–601; qual_sp249_ordinary_supply_test.go:10; qual_sp281c_lane_f_test.go:134; qual_drwa_supply_native_operation_test.go:499–end | Setup wait, native family accounting, cap/nonces, rollback, actual latest nonce reads, position join; detached conservation is not end-to-end admission. |

The prior Z1 15-group inventory and 16 tracker carries (evidence/sp2_49_z1_20261128/NOTES.md) are retained, not counted as discharged. T11 cap-raising C13/CEB approval, T14 real carriers, T15 creator continuity, T20 retirement/seals, T35 hostile/recovery, T38 candidate, T40 origin proof, O-T4/5/8/9 and O-L4, G19.H actual native read/overflow safeguards remain independent of the private operation.

## Decisions

| Point | Options; recommendation |
|---|---|
| 49-Q1 — C-N3/PB-02 (A2989–2992, A3100–3118, E.9.2; entries 22,54) | A: admit reviewed protocol registry/CEB representation and actual competent programme operation/lifecycle/factor/disposal/ownership policy and PB-02 evidence where applicable. B: retain affected workflows closed. Recommend A through SP2-48, B until evidence is accepted. Mandatory D1 and separate disposal remain fixed; no transfer mask is repurposed. |
| 49-Q2 — exact P05 class, normalized body, certificate and nonce (A2940–3027, D19, entries 18/57) | A: review a dedicated experimental exact-body contract with authoritative SupplyState.next_supply_nonce explicitly in both certificates and independently current PA/SA. B: adopt another reviewed form retaining all fields and authoritative nonce. Recommend A for qualification, no production format/reader by implication. The supply action nonce is owned by the origin SupplyState; equality and before-effect increment prevent same-state replay, and rollback restores the nonce only when the effect fails. It is distinct from the creator's latest nonce and GAS nonce. Independent nonce-contract review is required before admission. |
| 49-Q3 — terminal fee submitter and native debit (A2981–2999) | A: review shared internal burn core with authenticated destination-routed context separating fee submitter from actual origin debit/role and truthful event attribution; B: another proven adapter preserving native journal, output and fee semantics. Recommend A after its end-to-end qualification; never substitute an unsigned public builtin call or fabricate a signature. Terminal class can be origin-signed as well; no fallback from ordinary denial. |
| 49-Q4 — numeric/profile and metadata proof inputs (A2940–3027, entry 73.12) | A: admit explicit amount/certificate/resource limits and exact CEB public construction/payload proof producer with measured limits; B: leave affected consumer closed until supplied. Recommend A; zero/missing profile is not an implicit unbounded cap. |
| 49-Q5 — remaining evidence/role/closure interfaces (T11/T15/T40, PB-03, entry 18 D4/D5) | A: bind the reviewed SP2-35/36/38/52/78 current authority/creator/role, competent fulfilment evidence and origin transport/closure proof producers, including no-cap evidence. B: retain affected consumer closed pending those inputs. Recommend A; no new fulfilment oracle, new role, or replacement state ledger. |

## Experimental candidate boundaries

Q1/Q2/Q4/Q5: `supplyVerifiedOperation.go` consumes an authenticated current-policy observation for the exact body, rejects missing/false claims, verifies two distinct current-set certificates over a canonical bounded digest (including explicit action validity and SupplyState action nonce), and matches the actual normalized native parse before effect. Its test provider is synthetic; no production reader, policy, certificate tag, scope bit, resource value or dispatcher is admitted. The existing origin-only native writer remains the sole accounting/position effect owner.

Q3: the terminal class predicate is disjoint from ordinary factor admission, checks the exact retire-program action and terminal predicates, and does not classify on signature presence. The experimental native carrier is presently the authenticated origin-signed local carrier only. The unsigned destination-routed native adapter is not selected here: neither a synthetic origin caller nor an ordinary public builtin invocation is treated as an unsigned terminal authorization. The signed and unsigned terminal policy predicates and signed native effects are separately exercised, not offered as an end-to-end unsigned result.
