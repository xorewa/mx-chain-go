# SP2-41 — holder decision admission

Conditional component continuation, not admitted ingress or row acceptance.
Approved Part A §3.6, §4.4/4.5, §7.5 and E.16.4; F3 gate-12 worklist
(T22, SP2-26, SP2-38). The writer's native CAS is SP2-42.

The single admission predicate already binds the exact local current CEB,
dependency commitment, lifecycle/plane/fence, scoped final head and typed
authority/account inputs. The continuation contains all fact providers in the
existing read-only-native-state check: any native journal/root change
refuses and is rolled back; a same-value save is not a read either.
No authority, certificate type, profile encoding, positive eligibility
result or price is supplied by this change.

| ID | Needed decision/input | Admission consequence |
|---|---|---|
| SP2-41-Q1 (Q11, Q14, Q50.1) | Exact current CEB-pinned authority and signed decision body/certificate encoding, purpose set, scope, quorum, replay consumption, expiry/withdrawal semantics and authoritative canonical-final reader, with the selected limits. | The opaque body/certificate inputs remain typed dependencies; a fixture cannot become actual authority. |
| SP2-41-Q2 (T22, SP2-42) | Exact protected HolderProfileState and decision codecs and writer's authenticated native account/CAS implementation, including structural account facts, existing nonzero compatibility epoch, unmarked epoch zero and the current authority revision. | No read-only predicate may initialize the marker; no invented body or retained storage layout, default epoch for an existing state, or guardian predicate. |
| SP2-41-Q3 (SP2-26/38/52/55/58/61) | Actual complete local current-dependency source, setup readiness, currentized target, recovery fence, plane and closure-plan state readers installed against the processing shard. | No positive admission when a required factor is unresolved. No remote/global factor invented to substitute for local canonical currentness. |

No new native public dispatch, ordinary-token behavior or guardian semantics.
The production holder-writer path remains unavailable until the missing
inputs and prerequisites are established and composed.
