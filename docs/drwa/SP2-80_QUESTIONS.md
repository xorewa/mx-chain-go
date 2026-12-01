# SP2-80 — AM-012 presentation, source adoption and qualification

Exact published base 2cdea451f9354a8f87369a8d0b8fd1afe9f878f2.
This file requests dispositions of open inputs; it does not admit a native
operation or declare the audit closed.

## Established source boundary

The adopted R86 v1 presentation is already implemented in
api/shared/observation.go, observation-v1.schema.json, observationCodec.go,
observationAssembly.go and observationPresentation.go. The model expressly
distinguishes transport success, source/receipt availability and outcome
state. The full-block adapter in observationBlockCoordinates.go retains
explicit coordinates, not an as-of association, freshness or finality
claim. api/groups/observationOrdinaryPresentation.go leaves the legacy
query outcome UNKNOWN, and observationSubmissionAcknowledgement.go
demonstrates an uninstalled acknowledgement-only display. The node's
nativeResultObservation.go and nativeMetaResultObservation.go internal read
models are not business-outcome status or public producer admission.

The new independent display-snapshot regression exercises all seven
distinct observation kinds with separate supplied provenance, canonical
membership display, stale/unavailable settlement/return, and zero gas units
distinct from absent refund amount. It validates the unchanged codec and
ordinary envelope using synthetic read-model fixtures only. It is not proof
that the underlying observations occurred.

## Required decisions / construction review

| ID | Input required | Options and recommendation |
|---|---|---|
| AM012-1 | Exact versioned native evidence/observation representation and source ownership for each kind; distinguish it from the already adopted presentation. | A: separately review typed observations from actual owners, preserve explicit unavailable states, with the existing R86 adapter only at presentation. B: keep unsupported source kinds uninstalled. Recommend A for demonstrated owners and B until each owner is verified. No new wire authority implied. |
| AM012-2 | Which concrete native submission/receiving/finality and canonical settlement/return producers may supply experimental observations, their exact source/provenance and freshness contract? | A: use independently verified, current native owner observations and specify their bounded validity/scope as each consumer is admitted. B: retain UNKNOWN/UNAVAILABLE where evidence or admitted association is missing. Recommend A only after SP2-22 and relevant value-owner qualification; otherwise B. |
| AM012-3 | Actual economic payer/refund and source-completion observation contract and grant; separate them from result generation, return credit and settlement. | A: independently retained authoritative accounting/source completion observations from the owning rows. B: no promotion of public DTO or elapsed time to outcome. Recommend A when proven; B while pending. |
| AM012-4 | Native read and proxy/crawler/indexer/API integration authority and current pinned qualification for B3c G13.H/G20.H/G31.05. | A: approve isolated localnet-only composition with exact selected pins and independently checked source mapping, followed by SP2-65 client and selected-candidate qualification. B: leave detached presentation experiments uninstalled. Recommend A following explicit grant; no live service/transaction access in this row. |

Do not infer that a displayed FINALIZED member supplies native finality,
a refund display is settled, or absence of a later display implies a
completed effect. Reconcile independent audit findings against the exact
selected source and accepted observation contract before coordinator closure.
