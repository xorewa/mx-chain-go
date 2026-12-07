# SP2-17 — slice review index (7 December 2026)

Packet basis: `f2b9b4d54a0ee713dcc57a32dc6c88008424f3a3`. Model filenames below are `RWA/DRWA_SP2_17_Slice<N>_Expected_Models_DRAFT_<suffix>.md` relative to the programme root (not the Node checkout). Each linked packet binds the exact model SHA-256, checker, execution evidence, ordered receiving rows and first-use gates.

**SEC-05 common ceiling:** 120 s / 250,000 discovered states per case; 900 s only for the expressly authorized healthy three-leg projection (three-reader/leg for S03), with the same state ceiling. These are experimental bounds, not protocol parameters. The cited sections specify slice-local dimensions, progress premises, actual execution and limitations. Cutoff = incomplete, never proof.

| Slice / packet | Model suffix | SEC-05 bounds / results in model | Prototype consumers | Review at packet basis |
|---|---|---|---|---|
| [S01](slices/S01.md) | 2026-10-29 | L304–398; bounds L320–338 | P04, P13 | Dep ADMIT |
| [S02](slices/S02.md) | 2026-10-30 | L107–195; three-leg continuation | P06, P13 | Dep ADMIT |
| [S03](slices/S03.md) | 2026-10-31_r2 | L103–127 | P21 | Dep ADMIT; affected P21 model gate open |
| [S04](slices/S04.md) | 2026-10-31_r2 | L43–72 | P03, P10, P13, P18 | Dep ADMIT |
| [S05](slices/S05.md) | 2026-10-31 | L65–100 | P01, P02, P08, P13, P11 | Dep ADMIT |
| [S06](slices/S06.md) | 2026-10-31 | L28–64 | P02, P17, P20 | Dep ADMIT; native resource input open |
| [S07](slices/S07.md) | 2026-10-31 | L115–145 | P05, P15, P16, P19 | Dep ADMIT; native resource input/C-N3 open |
| [S08](slices/S08.md) | 2026-10-31 | L71–86; results L87–91 | P03, P04, P15, P17, P18, P19 | Prior ADMIT; citation recheck pending |
| [S09](slices/S09.md) | 2026-10-31 | L103–116; results L117–148 | P06, P21 | Corrected F1; recheck pending |
| [S10](slices/S10.md) | 2026-10-31_r2 | L109–116; results L363–373 | P06, P07, P08 | Corrected F2; content review pending |
| [S11](slices/S11.md) | 2026-11-02 | L99–114; results L115–119 | P04, P09, P10 | Corrected F2/N1; content review pending |
| [S12](slices/S12.md) | 2026-11-03 | L125–141 | P11 | Corrected F2; content review pending |
| [S13](slices/S13.md) | 2026-11-03 | L151–169 | P12, P13, P14, P16 | Corrected F2/F3; content review pending |
| [S14](slices/S14.md) | 2026-11-03 | L103–114; results L115–205 | P01, P05, P06, P08, P16 | Corrected F2/F4; content review pending |
| S15 | Approved later composition stage | No new slice run claimed | Before SP2-74 | Stage-held |

Review records: programme `evidence/f_lanes/SP2-17_MODEL_REVIEW_Dep.md` (S01–S07 recheck ADMIT) and `SP2-17_MODEL_REVIEW_Defects.md` (S08–S14 recheck in progress at index creation). All admissions are limited to their stated abstract scope. R2 measured/reviewed resource inputs, source/configuration and actual native first-use admissions are separate. S14 [applicability supplement](slices/S14_APPLICABILITY.json) preserves historical obligations; it does not confer per-item native/test credit. S10–S14 historical peer reviews were not independent.
