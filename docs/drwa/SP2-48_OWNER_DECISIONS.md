# SP2-48 — proposed synthetic decisions O1–O3 (for independent review)

**Status:** proposal only, not owner approval, native admission, selected production policy or a change to Part A. Applies only to the six adopted synthetic programme identities below. Entry 54 O4 (competent rights, claim, settlement and custody policy) and O5 (PB-02 acceptance before OPEN redemption) remain unchanged.

**Basis:** Architecture v4.2.8 (Part A); Plan L438/L630; owner entries 22 and 54; programme source `evidence/sp2_05_2026-10-21_codex/supply_binding.json`, SHA-256 `98e623dcd12a4c77f88d77a514453bccb03d98664e7a4a659bce253db2b00df3`. Reviewed `evidence/sp2_48_table_20261129/TABLE.md` SHA-256 `faad8fdcb1fef6fc87f09fe234a4fed1d9382dc779502cd8b3f39c5aa3f583fc` and `REVIEW.md` SHA-256 `20553c3a816cd09b3c9ba34d98c03e5a1ad997319e8e8a55b88283dbcd0441d1`, final readback L106–146: 5,142 fixed, 150 correctly unresolved, zero remaining reviewer differences, zero admissions. This page proposes values for those open directions; the new proposal itself still needs independent review.

## O1 — ordinary operation and lifecycle (A L2989–2992, L5143–5147, E.9.2)

| Regulated family (exact Go enum) | Increase capability proposed | Decrease capability proposed | Basis |
|---|---|---|---|
| Fungible (`Fungible`) | local mint | local burn | A L847, L5143, L5145 |
| New NFTv2 (`NonFungibleV2`) | create unique nonce only; no add quantity (proposed conservative restriction) | nonce burn | A L848, L863–872, L5144–5145; REVIEW L114–115 |
| SFT (`SemiFungible`) | create; add quantity only within the supported native family capability | nonce burn | A L850, L5144–5145 |
| MetaESDT (`MetaFungible`) | create; add quantity only within the supported native family capability | nonce burn | A L851, L5144–5145 |
| Dynamic NFT (`DynamicNFT`) | create unique nonce only; no add quantity (proposed conservative restriction) | nonce burn | A L852, L5144–5145; REVIEW L114–115 |
| Dynamic SFT (`DynamicSFT`) | create; add quantity only within the supported native family capability | nonce burn | A L853, L5144–5145 |
| Dynamic Meta (`DynamicMeta`) | create; add quantity only within the supported native family capability | nonce burn | A L854, L5144–5145 |

Legacy `NonFungible` (`NonFungibleESDT`) is explicitly excluded from regulated v1 issuance and both regulated ordinary supply directions; historical ordinary NFT compatibility is unchanged (A L849, L863–872). The two unique-family no-add choices propose closure of 14 previously open cells; they do not claim that TABLE settled the native grammar (REVIEW L114–116). Every unlisted family/operation combination, including global/system supply, is excluded from this synthetic matrix (A L5147; TABLE L24–25). The envelope below applies independently to each named programme, without assigning a token instance to a family.

| Lifecycle | Increase | Decrease | Basis / selection status |
|---|---|---|---|
| SETUP | conditional, initialization only | no | A L2989–2993, L5143–5145; no new decrease proposed; previously-started effect completion unchanged |
| SETUP_SEALED | no | no | A §4.3, L5143–5145 |
| OPEN | conditional | conditional | A L2989–2993, L5143–5145; decrease is proposed, not fixed |
| REQUALIFYING | no | no | A §4.3, L5143–5145 |
| WIND_DOWN | no | no (ordinary) | A L5143–5146; separate terminal contract |
| WIND_DOWN_SEALED | no | no | A §4.3, L5143–5146 |
| RETIRED | no | no | A §4.3, L5143–5146 |

| Synthetic programme suffix (synthetic-sp2-03-programme-) | Asset model | Closure plan | Ordinary matrix | OPEN redemption |
|---|---|---|---|---|
| 1 | property equity | burn-and-retire | above | NOT_ADMITTED |
| 2 | property equity | preserve-and-close | above | NOT_OFFERED |
| 3 | property-backed debt | burn-and-retire | above | NOT_OFFERED |
| 4 | property-backed debt | preserve-and-close | above | NOT_OFFERED |
| 5 | receivables | burn-and-retire | above | NOT_OFFERED |
| 6 | receivables | preserve-and-close | above | NOT_OFFERED |

**Recommend O1-A:** approve the **whole proposed ordinary capability/lifecycle matrix**, for all seven regulated families, both directions, all seven lifecycle states and all six programmes in the tables, including unique-family no-add, conditional SETUP/OPEN increase and conditional OPEN-only decrease. Conditional means only after exact supported native family capability, programme/CEB, origin, applicable holder/disposal restrictions and current clearance, competent independent approvals, accounting, full claim and qualification obligations are satisfied; it does not mean native permission now. No change to already-started-effect completion or to the separate terminal contract. **O1-B:** withhold approval of the entire proposed table and keep **all affected ordinary supply increase AND decrease operations** unadmitted until a complete adequate reviewed table is available. It is not a decrease-only hold and cannot approve remaining family/add/increase selections by implication. Both choices leave the fixed architecture envelope unchanged (A L2989–2993, L5143–5147, E.9.3 L9715; entry54 O1 L782; REVIEW L138). Neither offers OPEN redemption or gives current admission.

## O2 — factor and scope policy (A L1079–1112, L3100–3118, E.9.2–3)

| Factor | Increase candidate | Decrease candidate | Basis |
|---|---|---|---|
| B3 | required: current origin holder profile | required: same | A L1079–1081, L3111 |
| C1 | required: current origin may hold | required: same (conservative synthetic policy, not a universal disposal rule) | A L1087, L1092–1094, L3111 |
| C2 | not applicable in its existing forward-debit meaning | not applicable in its existing forward-debit meaning; independent disposal assessment needed | A L1088, L3113–3116 |
| C3 | not applicable in its existing forward-credit meaning; independent supply receipt assessment needed | not applicable in its existing forward-credit meaning | A L1089, L1114, L3113–3116 |
| C4 | required: current applicable validity window | required: same | A L1090, L3101–3109 |
| D1 | required, fixed | required, fixed | A L201, L3108–3109, L9716–9717 |
| E1 | required: direction and applicable restriction assessment | required: direction and applicable restriction assessment | A L1112, L3112–3118, L9718–9719 |

### Exact restriction mapping and disposition

The candidate factor set is {B3,C1,C4,D1,E1}; {C2,C3} are non-applicable **only as their existing forward-transfer factors**, not as blanket exemptions from receipt/disposal provisions. The restrictions below apply to the designated origin in every conditional row and all six programme identities; the proposed supply-only assessment meanings are not yet demonstrated by the existing forward scopes.

| Existing or required assessment | Ordinary increase | Ordinary decrease | Approved basis / disposition |
|---|---|---|---|
| Holding / current eligibility | C1 current may-hold required in candidate | C1 current may-hold required in candidate | A L1087, L1092–1094; conservative candidate both ways, not an adopted mask |
| Existing `may_receive` / `receive_locked` (C3) | C3 presently governs forward credit, not automatically mint/create/add; exact supply receiving applicability **OPEN/HOLD** | No forward credit; no supply receipt inferred | A L1089, L1114, L3113–3116, L9719; REVIEW L112 |
| Existing `HOLDER_RECEIVE` | Current scope is holder-forward and governed administrative recipient credit; no automatic supply-credit application or waiver. Exact applicability to receiving supply **OPEN/HOLD** | No recipient credit in ordinary burn; no extension to destruction proposed | A L1114, L4651–4653, L9719; REVIEW L112 |
| Existing `may_send` / `transfer_locked` (C2) | No forward debit; not a supply-credit permission | Current forward-debit rule is not a destruction permission. Exact relationship of transfer lock to ordinary disposal **OPEN/HOLD** | A L1088, L3113–3118, L9718; REVIEW L113 |
| Existing `HOLDER_SEND` | Forward debit scope not inferred for supply credit | Forward-only scope cannot be silently extended to burn; no automatic override of applicable disposal controls. Exact destruction restriction representation **OPEN/HOLD** | A L3113–3118, L4622–4624, L4649–4656, L9718; REVIEW L113 |
| Direction token scope | TOKEN_SUPPLY_INCREASE | TOKEN_SUPPLY_DECREASE | A L3112, L9718–9719; names fixed, complete applicable scope assessment still due |
| Independent supply receipt / disposal requirement | Candidate requires an affirmative current supply-origin receipt assessment, with the applicable receipt restrictions resolved; no known compatible consumer input establishes those meanings here | Disposal applies for every ordinary burn in all six actual synthetic bindings; require an affirmative current disposal assessment for that effect, not a forward send decision | A L3113–3118, L9718–9719; six programme supply_binding.json ordinary_burn_disposal_restrictions_apply=true; O3-HOLD below |

**O2-A (candidate retained, NOT approval-ready):** review the above factor set together with a complete compatible supply-specific receiving/disposal interpretation, then present the supported exact mappings for approval. The current evidence does not establish whether the existing receipt restriction/lock or transfer lock/disposal applies beyond its demonstrated forward meaning. Choosing this candidate now would leave those required cells unresolved; it is not an available admission decision. **Recommend O2-B (HOLD):** withhold all affected ordinary increase/decrease direction masks and all holding/receiving/disposal scope approvals until that completed mapping is reviewed. No default, inferred exemption or execution permission. D1 and applicable disposal restrictions remain mandatory (A L3108–3118; entry54 O2 L783; REVIEW L112–113, L139).

## O3 — representation (A L3109–3118, §4.11, E.9.3)

The need to distinguish direction-specific origin receipt and disposal from existing forward debit/credit meanings follows A L3113–3118 and L9718–9719. But necessity of a new numeric scope or a specific additional encoded representation has **not** been demonstrated by the reviewed inputs. Existing token direction scopes remain unchanged; existing holder scopes retain A L4620–4624 and L4649–4656. Current ordinary-disposal policy values are an internal conditional consumer input, not evidence of an authoritative committed restriction producer or of a compatible CEB encoding. A separate receipt assessment is not demonstrated.

| Option | Exact current disposition and consequence |
|---|---|
| O3-A: distinct supply receipt/disposal representation | Candidate direction only, NOT approval-ready. No specific authoritative CEB/record encoding, producer, consumer binding or independent compatibility evidence established; no scope bit or executable representation selected. |
| O3-B: explicit scope extension | Candidate direction only, NOT approval-ready. No specific extension or numeric allocation demonstrated; any unsupported semantic change requires explicit amendment and TQ-002 mapping. |
| **O3-C (recommended HOLD)** | Retain all affected ordinary supply capabilities unadmitted pending a concrete supported representation and independent evidence of necessity, authority/currentness, exact binding, preserved existing scope meanings, compatibility and qualification. No change to either token or holder scope codes. |

A L3112–3116, L9706–9709, L9718–9720; entry54 O3 L784; REVIEW L140 require this hold rather than approval of a semantic preference. A future proposal must show exact supported representation, owning authority, mapped consumers, compatibility and independently reviewed qualification; this page cannot approve an unspecified implementation.

**Decision requested after Fresh19 independent recheck:** O1-A for the full synthetic proposal, or O1-B full hold; O2-B and O3-C explicit holds only. O2-A/O3-A/O3-B remain candidate directions for subsequent reviewed engineering, not current owner approval requests. Even O1-A does not admit affected operations while O2/O3 are held. No real programme policy, PB-02 acceptance, automatic admission, changed authority floor, numeric wire allocation or production deployment follows. O4/O5 stay precisely as entry54 L785–786 states.

**Fresh19 review disposition:** F1 exact seven families/legacy exclusion; F2 full O1 approval or full hold; F3 explicit restriction mapping with unresolved supported meanings held; F4 explicit O3-C hold (no unsupported representation selected). Evidence: `evidence/f_lanes/SP2-48_DECISION_PAGE_REVIEW.md`. Recheck required; this is not independent acceptance.

## Decision — owner entry 244 (6 December 2026)

Owner decision ledger `evidence/claude_reviews/briefs/OWNER_DECISIONS.md`, entry 244, adopts the independently admitted proposal in signed Node 95e872f04b8ea277685c02a88003fc2f5a78a677 (proposal SHA-256 e95f84201a9220f5cc91d3e8cebdaea4943688c8ce2f39737718d4ef616a56b3).
- **O1-A approved:** “O1-A: approve matrix (Recommended)” — whole design matrix for the six synthetic programmes only.
- **O2-B and O3-C held:** “Hold O2 and O3 (Recommended)” — all affected ordinary supply masks and representation remain unadmitted until a complete reviewed supported mapping exists. Current D1 and applicable disposal restrictions remain mandatory.
- O4/O5 remain unchanged under entry 54 L785–786. No real programme policy, PB-02 acceptance, OPEN redemption, workflow admission, new scope bit or numeric allocation follows.
