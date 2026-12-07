# SP2-20 / SP2-77 — positive current-domain preservation model

Scope: approved Part A §3.1 L973–1015 (all 24 authoritative record
kinds), P20 L6372–6375, Plan L579, SP2 tracker L53 and the SP2-17
S6 expected-model interface. This is the independent semantic preservation
oracle, not a new schema, authorization, manifest, policy selection or
security campaign. No programme-specific values are allocated here.
Source baseline for the model: `5b5847842bbdb5e8601fb550c631727d7543ad28`.
SP2-38's pending competent selections remain HOLD.

## Expected state

For an already approved successful committed generation, let the model
contain a map of semantic record identities to their committed values and
a separate map of ordinary account observations. The expectations are
supplied by the adopted fixture's independent semantic values, **not**
read from the implementation and then treated as the expected answer.
A native root is a receipt for the actual generation, not an independently
predicted cryptographic digest. Compare roots across reconstruction of
the *same* generation; do not require different supported physical
representations to share a root. Ordinary values and the semantic record
identities/values must remain equal across supported representation
changes. The journal is empty at each committed observation. Readback
at a retained root does not create a newer state. A freshly constructed
reader/cache must return the same retained observation as the warm one;
no implicit currentization or owner-policy decision follows from a read.

| Part A line / authoritative kind | Independent expected positive observation for a retained generation | Current component / receiving scope |
|---|---|---|
| 980 Bootstrap Intent | Same committed intent identity, immutable approved body and consumption state | registration/bootstrap; SP2-38 |
| 981 Regulated Token Registry Entry | Same membership identity and permanent presence; index count and sequence agree | native membership/projection; SP2-38 |
| 982 Activation Record | Same token activation disposition and bound record | activation; SP2-38 |
| 983 CEB Version | Same immutable epoch identity and complete body | CEB codec/reader; SP2-38 and governed updates |
| 984 CEB Pointers | Same prepared/current epoch references at that generation, independent of read order | current CEB reader; SP2-38/52 |
| 985 Lifecycle Release Control (LRC) | Same released lifecycle value and version at the retained root | lifecycle control; SP2-38/52 |
| 986 Recovery Rebind Fence | Same retained fence state and associated recovery identity | programme recovery; SP2-52/55 |
| 987 Holder Profile State | Same marked state and control epoch | holder record reader; SP2-41–43 |
| 988 Eligibility Decision | Same decision body, validity, control epoch and reference | holder record reader; SP2-41–43 |
| 989 Financial-Crime Decision | Same opaque decision, validity, epoch and commitment | holder record reader; SP2-41–43 |
| 990 Emergency Restriction Head (`EmergencyRestrictionHead`) | Same subject and retained head | emergency record reader; owning holder/token controls |
| 991 Governed Action State (GAS) | Same stored action, immutable payload reference, status and next nonce | governed record reader; governed action rows |
| 992 Active Governed Action Set | Same set membership, count and commitment | governed action records; governed action rows |
| 993 Supply State | Same supply origin, cumulative issued, live and applicable nonce supply | supply records; SP2-49/51 |
| 994 Position Tracking State | Same applicable position observations and aggregate commitment | position records; SP2-49/51 |
| 995 Transfer Authorization Nonce State | Same retained next nonce per semantic identity | transfer authorization; owning holder/transfer rows |
| 996 TAES | Same pending settlement observations (including authorized absence after completion) | transfer authorization; owning transfer rows |
| 997 ATES | Same pending or retained terminal observations | administrative transfer; owning transfer rows |
| 998 Open Effect | Same nonterminal effect set and accumulator | open effect accumulator; effect/settlement rows |
| 999 DRWA Plane State | Same retained network plane | network plane codec/reader; plane rows |
| 1000 Root Authority Effectivity Fence | Same lineage and retained transition state | root effectivity; root/control rows |
| 1001 Convergence State | Same transition/phase identity, configured set, acknowledgement progress and commitment | convergence records; SP2-22/23 and later consumers |
| 1002 Independent Reconciliation Record | Same record at the exact adopted subject locus, when applicable; no inferred authority or manufactured reconciliation | later owning reconciliation producer |
| 1003 Terminal Evidence | Same permanent technical retirement commitment, when applicable | later terminal producer |

Part A L1014 onward separately names authority-set versions/current
scoped lineage and technical-root pointers; their retained identities,
bodies and references have the same preservation obligation. Release-pinned
configuration is not a mutable account-generation value.

## Executable positive observations on the current subject

The table is a complete normative **model index**, not a claim that
each record is already present in one test node. This distinction is
required by the layer rule: a later producer's actual typed state is
a receiving fixture for subsequent integrated qualification, not a
prerequisite for proving the earlier generic storage behavior.

* Existing `TestQualR38SP220PositiveMembershipHistory`: independent
  membership counts/order and unrelated ordinary values across three
  retained roots in both supported data-trie representations.
* Existing `TestQualR38SP220OrdinaryNativeMigrationRoute`: independent
  ordinary values and migration statuses across three retained roots.
* New `TestQualR38SP220OrdinaryMigrationDiskLifecycle`: actual native
  ordinary account migration on a pruning-backed LevelDB; independent
  model of four values and two migration statuses; three generations
  visited warm and after cold reopen, plus independently synced target
  and complete healthy disk verification.
* Existing `TestQualR38SP220CommittedCacheHistory` and
  `TestQualR38SP220CompleteHistorySyncAndColdReadback`: independently
  expected ordinary/history values, retained roots and complete healthy
  target synchronization/verification. The history's protocol-owned
  sample records are fixture bytes, not evidence of every typed producer.
* Existing inert typed reader evidence:
  `TestQualF1OrdinaryHolderProjectionReopen`,
  `TestQualF1OrdinaryHolderBodyDataReadback`,
  `TestQualF1OrdinaryHolderEnvelopeDataReadback`,
  `TestQualF1OrdinaryPendingRecordCASReopen`.
  These observe data and generic storage without selecting a competent
  holder policy.
* Existing producer-component evidence (not a claim of re-execution):
  activation reopen (`TestQualSP238ReopenAcrossTheActivationBoundary`),
  governed record persistence (`TestQualFA01RecordsProtectedGASPersistence`),
  supply and positions representation preservation
  (`TestQualDRWAP20SupplyAndPositionsSurviveNativeDataTrieMigration`),
  ordinary convergence disk readback
  (`TestQualSP223Z6OrdinaryConvergenceDiskReadback`).
  Current exact integrated producer evidence remains with their owning
  rows.

No future topology migration is modeled as supported: Part A L1010–1013
explicitly fixes the v1 shard layout. The model makes no claim for an
unselected dependency, a new state writer, or the delegated adversarial
qualification. The selected final exact-candidate all-domain comparison
must bind the actual producer observations to these expectations as each
owning row delivers them.
