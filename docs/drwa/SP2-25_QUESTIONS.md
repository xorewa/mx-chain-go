# SP2-25 — D17 / AN-03 classifier qualification

Base 2cdea451f9354a8f87369a8d0b8fd1afe9f878f2.

Existing process/drwa/nativeClassification.go owns the executing candidate
and published read-only classifier. Its operation coverage is paired with
factory/processing/qual_sp225_installed_meta_test.go,
qual_sp225_installed_shard_test.go, factory/api/qual_sp225_query_classification_test.go,
and the native dispatch/lifecycle qualification. These are source-level
components and in-process evidence, not the final enabled route inventory.

The new ordinary readback regression exercises the existing native genesis
fixture across three committed empty candidates and independent read-only
classifications. Both native account roots and journals remain unchanged;
no token registration, administration or value action is performed.

| ID | Open input | Options and recommendation |
|---|---|---|
| D17-1 (integration prerequisite) | Confirm the exact selected native owner/processor inventory and actual earliest-classifier placement in each newly admitted route, together with the final SP2-20/21 and T08/T44 evidence. | A: reconcile the actual generated and curated inventory with the code, qualify each owner's ordering, retained state and ordinary differential and carry final all-route evidence to SP2-68. B: retain unproved mechanisms unsupported pending that evidence. Recommend A on approved, demonstrated mechanisms and B otherwise. Do not select an additional route or alter classification semantics to obtain a positive case. |

No new owner policy value, production route, independent acceptance or
tracker status asserted.
