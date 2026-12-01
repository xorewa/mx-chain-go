# SP2-21 — IA-05 containment qualification

Base 2cdea451f9354a8f87369a8d0b8fd1afe9f878f2.
This is qualification work at the existing owner boundary, not admission of
a new native processor or action.

The published owner is process/drwa/rollbackContainment.go. Its Execute,
Commit, Recover and Abort paths separate uncommitted candidate outputs from
committed outputs; native-owned persistence remains with the actual outer
processor. Existing qual_drwa_rollback_containment_test.go covers
account-store fault recovery, partial persistence, retained roots, pruning
and concurrent ownership. The new fixture asserts a healthy abandoned
candidate leaves both original roots, balances and journals unchanged and
does not return output, then a fresh candidate commits a different valid
balance change and its own output. This is an ordinary native-account
fixture, not a claim about a fully integrated block processor.

| ID | Open input | Options and recommendation |
|---|---|---|
| IA05-1 (integration prerequisite) | Confirm the final selected native mutation/processor ownership inventory and actual outer persistence/rollback contracts through the dependent rows, including the selected P20 and T04/T41 evidence. | A: each owning route demonstrates that its own state, output and resources remain within the admitted native boundary, then integrate exact ordinary comparisons and selected candidate evidence. B: leave the unproved route unadmitted. Recommend A on verified owners and B otherwise. The core containment helper does not by itself establish every route's rollback. |

No independent audit, final selected-candidate CI or row closure is claimed.
