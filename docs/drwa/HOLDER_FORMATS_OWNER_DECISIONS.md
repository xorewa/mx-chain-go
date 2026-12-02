# Owner decisions — synthetic holder formats

**Approval requested, not recorded.** Localnet only. Choose one answer
per row; alternatives requiring replacement details remain open until supplied.
No production settings, transaction or deployment authorized. A = Part A;
N = pinned round-19 source; see [format draft](HOLDER_FORMATS_SYNTHETIC.md)
for exact technical contracts and source identities. H numbers identify
the independent review questions. Choices cannot waive Part A's checks.

## Needed for the first plain same-shard transfer

| Decision | Options and consequences | Recommendation and basis | Test-profile setting |
|---|---|---|---|
| 1 (H1) Record format | A: use reviewed bytes (Batch, fixed-width numbers, raw addresses/token IDs, native hash, field order, keys and version 1). B: supply a replacement; redo all affected reader/writer vectors together. | A; reuse N registrationRecords, holderDecisionAdmission, emergencyHeads; A109–111,6246–6249 leave bytes to normative set. Layout/scope below are separate choices. | Codec/key/domain/hash IDs and first version (§§1–2). |
| 2 (H2) Pending storage | A: one slot per record with version inside. B: version in key as described in Part A; needs revised key and single-live-successor enforcement. | A; N pendingFinalRecords.go:71–97; A5209 one live successor. Resolve difference explicitly. | Pending path layout. |
| 3 (H3) Wallet profile scope | A: one marker shared across all tokens/programmes. B: one per wallet per token; separate CAS and proof, more state, programme isolation. | A; A987/2019 have no token field and A11655 has no epoch writer; weigh A2691/11345 independence. | Profile key scope. |
| 4 (H4) When marker becomes official | A: direct marker written with first pending decision; simpler, explicit exception to literal A3939 needed. B: marker pending then final before or with decision; needs ordering, envelope, reserve and concurrency design. Neither permits provisional positive transfer. | B; A3939–3940 applies to every authoritative record. A2021–2025/5631 explain A's safety argument (immutable epoch, CAS, rollback). | Profile canonicality and layout. |
| 5 (H5) Never-record proof | A: exact committed root, full local state, accepted genesis inventory, pinned-source writer/reachability inventory of retention, restart continuity and journal recheck (§3). B: specify another equally authenticated design; qualify before positive use. | A; A2021,5631,5642–5643,7092; N missing-key GetProof test is not a witness. | First-record proof and descriptor. |
| 6 (H5) Proof provider | A: assign native committed-state reader, with typed DRWA owner rechecking under journal; name exact component and root/restart boundary. B: designate another qualified native provider; supply same evidence. Neither permits API/relayer assertions as proof. | A; A1005–1012,2021–2037,5508,5730 and N protectedState.go. Exact component not yet named. | Native proof owner and boundary. |
| 7 (H7) First emergency head | A: first active restriction is version 1; never-restricted holder needs authenticated absence at transfer time. B: final inactive head before ordinary use (extra write/finality per holder); separately allow active first deny for a headless holder in FAIL_SAFE. Current N cannot implement either unchanged. | A; accepted SP2-54 Q12.1, A1112,4596,5691,5735. N emergencyHeads.go:422–432,444–449 refuses initialize in FAIL_SAFE and add without head. See draft §2 for both paths. | Emergency inception and E1 no-head rule. |
| 8 (H7/H14) Inactive creator **only if #7=B** | A: programme administration creates inactive in NORMAL under separately approved purpose. B: name different explicitly scoped inactive creator. Active first deny remains Emergency Authority, including FAIL_SAFE; never implicit CDA/FCA authority. | A if B selected; A1321–1350,4628–4636,5691,5735; N does not map this purpose. | Inactive creator role/purpose. |
| 9 (H8) Eligibility lifetime starting point | A: count from valid_from; future scheduling could extend write-to-expiry time. B: count from write to expiry including any wait; less usable window when delayed. Both require ordered window and inclusive gate checks. | A with next choice; A2843–2845 decision lifetime; B resembles A2893–2896 clearance rule. | Eligibility lifetime reference. |
| 10 (H8) Future start | A: no future start at writing; only immediately effective or already-started windows. B: allow future start with explicit finite advance limit; deny until start. | A for first transfer; A1090,5571–5575 evaluate actual header time; no scheduling needed. | Future-start permission and advance limit if B. |
| 11 (H9) Eligibility maximum | A: 596,000 ms; immediate-start write needs renewal within about ten minutes. B: supply different finite cap and qualify. | A test only; Q2 certificate ceiling, N synthetic proposal 149 × 4,000 ms, not measured decision lifetime; A2843–2845. | max_eligibility_decision_lifetime_ms. |
| 12 (H10) Clearance maximum | A: 220,000 ms since writing; renew within 220 seconds. B: select different finite cap and qualify. | A; one synthetic epoch, 55 × 4,000 ms; A2873–2874,2893–2896. Finality consumes part of both windows. | CEB max_clearance_lifetime in ms. |
| 13 (H11) Eligibility certificate cap | A: 596,000 ms signed window maximum. B: different finite cap; shorter gives less submission time. | A; Q2 ceiling, A1236–1243; not decision expiry. | max_holder_eligibility_certificate_lifetime_ms. |
| 14 (H11) Crime certificate cap | A: 596,000 ms maximum. B: different finite cap; shorter gives less submission time. | A; Q2 ceiling, A1236–1243; not clearance expiry. | max_holder_financial_crime_certificate_lifetime_ms. |
| 15 (H11) Cap control | A: admitted network profile; changes need qualified profile transition. B: exact CEB; changes require governed closed currentization. | A for network synthetic ceiling; A1236–1243,7090 require per-class bounds, no fallback. | Certificate cap schedule owner/update rule. |
| 16a (H12) What the certificate signs | A: exact reviewed §4 digest preimage. B: supply replacement exact binding and qualify. | A; A1234–1236,5210–5211; preserve N certificate grammar. | Writer digest preimage. |
| 16b (H12) Certificate nonce | A: use native predecessor version. B: specify another state-owned replay construction and qualify (not a caller-chosen number). | A; A1235,5210–5211; N scopedNonceSources unmapped. | Writer nonce source. |
| 17 (H13) Failed submission | A: at most once per committed predecessor; same valid certificate remains usable after rollback/refusal if current checks pass. Submitter must obtain trustworthy nonapplication evidence before retry. B: once per attempt even after failure; requires separate durable attempt-consumption design, not supported now. | A; A5208–5212,5716–5718,5744. Neither allows duplicate committed application. | Certificate reuse/submitter investigation rule. |
| 18 (H14) Who writes decisions | A: exact current Compliance Decision Authority writes eligibility, Financial-Crime Authority writes crime. B: provide explicitly approved alternative authority mapping; no substitution under current Part A. | A; A1323–1350,5725–5727; N authorityConstitution.go:640–652. | Two scoped slots, actual authority refs and programme scope/owner evidence. |
| 19 (H14/H17) Member count | A: five per synthetic set. B: larger bounded set; measure extra work. | A; D01 A1172–1175 minimum five; N synthetic proposal bound. | Roster count/limit. |
| 20 (H14) Signature threshold | A: at least three of five (or stronger mandatory role floor). B: choose stronger threshold; more actual signers needed. | A minimum; A1172–1175; N ordered Ed25519 64-byte signatures. Actual independent keys/rosters and mandatory members must be supplied. | Threshold/mandatory-member rule. |
| 21 (H15) Confidential commitment | A: approved 32-byte native-hash construction with exact confidential canonical preimage, purpose separation and hiding method supplied. B: supply other reviewed confidential construction; update codec if needed. | A; A2842,2874–2893 minimize disclosure; inert label hashes only show width, not actual privacy. | Commitment preimage/domain/hiding/evidence profile (still open). |
| 22 (H16) Holder restriction bits | A: send 0x40, receive 0x80, administrative 0x100. B: supply replacement distinct bits; requalify every reader and interpretation. | A; A4608–4618 order, N qual_f1_emergency_heads_test.go:115. | Holder mask mapping. |
| 23 (H16) Keep restriction interpretation | A: persist profile ID and preserve on successors. B: supply different durable interpretation contract; never remap existing restrictions. | A; A4606–4607, N emergencyHeads.go:452. | Persisted profile reference. |
| 24 (H17) Record limit | A: 4,096 bytes maximum; measure whole holder frame. B: supply different finite bound and qualify. | A; N synthetic proposal line 33, A7088–7091. | RecordBytes. |
| 25 (H17) Field limit | A: 2,048 bytes; measure actual fields. B: supply different finite bound and qualify. | A; same basis as #24. | FieldBytes. |
| 26 (H17) Funding | A: submitter/relayer pays reserved write/finalization cost. B: name other admitted payer with equivalent coverage. | A; A5219–5235,5715–5718,5744. Exact collection rule needs qualification. | Payer/reserve ownership. |
| 27a (H17) Gas amount | A: measure actual holder writer path then choose finite gas amount. B: supply measured schedule for exact path and verify applicability. Neither permits guesses. | A; A7088–7091; no holder measurement yet. | Writer gas schedule. |
| 27b (H17) Finalization reserve | A: measure actual promotion path then choose finite reserve. B: supply applicable measured reserve schedule and verify. Neither permits guesses. | A; A5219–5235,7088–7091. | Finalization reserve amount. |
| 28 (H18) Source policy | A: may send without may_hold if other gates pass. B: additionally require may_hold. | A; A1092–1094 default, Q14/Q50.1 plain transfer. | source_must_remain_eligible false/true. |
| 29 (H18) Source flags | A: approve minimum pass flags, may_send=true and transfer_locked=false (may_hold=true also if #28=B); expressly supply remaining flags. B: supply fuller lawful synthetic flag set passing same gates. | A; A1087–1094. Unused flags not inferred. | Source five eligibility booleans. |
| 30 (H18) Recipient flags | A: approve minimum pass flags, may_hold=true, may_receive=true, receive_locked=false; expressly supply remaining flags. B: supply fuller lawful synthetic flag set passing same gates. | A; A1087–1090. | Recipient five eligibility booleans. |
| 31 (H18) Clearance | A: independently authorize true fresh clearance for both holders with admitted synthetic evidence. B: withhold clearance; corresponding transfer denies. | A if evidence supports it; A1100,2893–2896. | Two clearance flags, expiries and actual evidence. |
| 32 (H18) Restrictions | A: prove no applicable source-send/destination-receive restriction according to #7. B: retain applicable deny and transfer must refuse. | A if proved; A1112,4646–4654. All other restrictions retained. | Actual holder E1 proof/state. |

### Also required for the first transfer if #7 selects B

| Decision | Options and consequences | Recommendation and basis | Test-profile setting |
|---|---|---|---|
| 34 (H11) Inactive initialization certificate cap **if #7=B** | A: 596,000 ms; B: supply different finite maximum. | A; Q2 ceiling, A1236–1243, after purpose admission. | max_holder_emergency_initialize_certificate_lifetime_ms. |
| 38 (H16) Head times **if #7=B needed for initialization too** | A: omit optional activation/lift times. B: store native header ms, qualify producer; no timed lift. | A; SP2-54 Q12.1, A4591–4592,4670–4672. | Optional-time encoding. |
| 39 (H16) Authority version **if #7=B needed for initialization too** | A: U64 for single-set creation/add including lawful zero. B: opaque native reference bytes with exact approved encoding. Multi-set release separate. | A; A4587,4590 and N certificateContract.go. | Single-set authority-version encoding. |

## Other holder paths

Not required for the ordinary positive transfer itself, but required scope.
Emergency first-add availability must be qualified before admitting either
emergency contract; no waiver of FAIL_SAFE or terminal-seal rules.

| Decision | Options and consequences | Recommendation and basis | Test-profile setting |
|---|---|---|---|
| 33 (H6) Wholly restrictive first decision | A: still require B3 and initialize marker. B: permit without either; needs explicit epoch binding and later onboarding design, not default epoch. | A; A2021 says first accepted holder-scoped decision; A5729 says positives. Emergency separate (A5735). | Restrictive-first B3/profile rule. |
| 35 (H11) Add certificate cap | A: 596,000 ms; B: supply different finite maximum; qualify break-glass feasibility in both planes. | A; Q2, A1236–1243,5691. | max_holder_emergency_add_certificate_lifetime_ms. |
| 36 (H11) Release certificate cap | A: 596,000 ms; B: supply different finite maximum; neither overrides independent floor/plane. | A; Q2, A1236–1243,4633–4636. | max_holder_emergency_release_certificate_lifetime_ms. |
| 37 (H14) Release authority | A: Programme Administration plus independent release class; Emergency Authority adds only. B: supply explicitly approved compliant independent release floor; current floor stands until resolved. | A; A4628–4636; N authorityConstitution.go:606–616. No release during FAIL_SAFE. | Release slots/floor and exact multi-set reference still needed. |

Actual identities, keys, unused flags, commitment details, retained
holder count/bytes and per-epoch writes, and measured gas/reserve values
must be supplied individually; none is conditionally guessed. All settings
are documentation labels, not installed fields. Recommendation alone
does not freeze a format or authorize a writer.
