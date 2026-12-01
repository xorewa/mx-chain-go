# SP2-20 / SP2-77 — P20 persistence and ordinary key equivalence

Base 2cdea451f9354a8f87369a8d0b8fd1afe9f878f2.
No new production format, namespace or mutation path.

P20 already has native Go seed corpora and recovery qualification:
process/drwa/fuzz_sp220_storage_writes_test.go,
process/smartContract/processorV2/fuzz_sp220_contract_storage_test.go,
state/fuzz_sp220_migration_test.go,
integrationTests/state/stateTrie/qual_sp220_protected_recovery_test.go,
and state/syncer/qual_sp220_protected_child_sync_test.go. The repeated
readback test uses the existing committed native-history fixture and checks
the exact account root, child leaves, ordinary values and empty journal
over repeated reopen/read cycles. It changes no existing assertion.

| ID | Open input | Options and recommendation |
|---|---|---|
| P20-1 (qualification scheduling, not a policy change) | Confirm the exact selected descendant and bounded campaign/resource schedule for retained P20 qualification, including the required independent state model and selected migration/recovery environment. | A: preserve the existing corpora, use reproducible bounded campaigns and final exact-candidate native recovery/equivalence evidence after SP2-17/18 and pin admission. B: carry component evidence only until those external dependencies are admitted. Recommend A; use B in the interim. No duration, seed count, or resource limit is an owner-approved production value merely because a local experiment ran. |

SP2-77 is merged into this row by the tracker and Plan L579. The trace ID
does not authorize a second implementation or separate acceptance. Exact
row closure requires the complete P20 evidence and applicable upstream
qualification on the integrated selected candidate. No new independent
audit or tracker status is asserted here.
