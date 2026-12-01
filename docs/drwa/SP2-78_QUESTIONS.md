# SP2-78 — experimental certificate and closure-bound evidence contracts

Base 2cdea451f9354a8f87369a8d0b8fd1afe9f878f2.

process/drwa/certificateContract.go already implements experimental canonical
body encoding and certificate verification using an explicitly supplied
scope and approved bounds. supplyEvidence.go supplies a closure-bound
experimental writer/verifier and native canonical reader adapter. Existing
qual_sp278_certificate_test.go and qual_sp278_supply_evidence_test.go retain
independent expected experimental fixtures. The new detached supply-codec
test checks deterministic serialization, separate returned buffers, unchanged
input quantity and untouched native account root/journal. It generates no
signature, authorization, witnessed state or canonical proof.

| ID | Required input | Options and recommendation |
|---|---|---|
| C78-1 | Exact adopted certificate purpose/class, domain and versioned representation for initial admitted consumers, including lifetime/bounds and current constitution. | A: use the experimentally demonstrated encoding only for approved classes after independent compatibility, scope and measured resource review; B: leave unsupported classes unadmitted. Recommend A only on proven classes, otherwise B. Preserve existing owner decisions; no new default lifetime or format. |
| C78-2 | Actual canonical source-owner closure and supply evidence contract, its exact selected currentness/provenance and resource profile. | A: integrate the owning canonical source and native supply owner once SP2-22/23/24 and SP2-27 evidence is admissible, then reconcile all relevant quantities and roots; B: keep the experimental codec and unavailable unsupported source. Recommend A following source admission; B pending it. |
| C78-3 (SP2-64 hand-off) | Exact independent expected fixtures and final selected source/consumer integration and section 14 evidence. | A: preserve existing experimental fixtures, extend them for approved class-specific owners, verify the complete selected chain and carry integrated reconciliation to SP2-64. B: retain only component-level evidence. Recommend A for final qualification. |

No authentication or native positive outcome inferred from serialized
read-model bytes. No row acceptance or independent audit claimed.
