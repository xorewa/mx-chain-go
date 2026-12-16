# Ordinary equivalence receipt index

This optional read-only comparator complements `ordinary_pair_receipt.py`.
It performs no test, native execution, signature check or provenance acquisition.
The evidence owner authenticates the exact subjects, fixture/source bytes,
dependency locks, commands and independently expected ordinary outputs first.

`python3 -B .github/ci/ordinary_equivalence_receipt.py --manifest index.json`

The manifest has schema `ordinary-equivalence-receipt-v1` and a nonempty
`cohorts` array. Each cohort has a unique `id`, one exact `package`, exact
named `tests` (including any expected leaves), and subject records named
`candidate`, `reference` and `third`. The third record may be null;
individual modes on any subject may also be null. The two required subjects
have distinct full revision identities. A third record may use the same
revision when it denotes a separately evidenced execution context.

Each non-null subject has the same `revision`, `locks`, `sources` and
`modes` fields as the pair tool. The declared fixture/source digest maps
must agree. Distinct full dependency lock digests are retained, not assumed
equal. Both normal and race modes are present as keys; a supplied mode has
`exit`, `events`, `profile`, and `output`. Artifact references have a
`file` relative to the manifest directory and its lowercase SHA-256. All
artifact paths must be distinct across the manifest. A passed mode requires
an exact named test stream, terminal package pass and nonempty atomic
profile. A nonzero exit is recorded as nonpassing, without positive event
or output-equivalence credit; its profile may be null.

An `output` may be null, or an independently captured canonical ordinary
output artifact. The tool compares its exact bytes by hash only; it does
not normalize outputs, infer equivalence from passing tests, compare log
timings, or derive observations from a coverage profile. It reports
candidate/reference, candidate/third and reference/third separately in each
mode. Missing comparisons have null results; actual nonpassing exits are
reported distinctly from missing evidence. A matching receipt is not an
independent oracle, installed-system qualification, aggregate coverage,
or acceptance gate.

## Layer-local structured observation interface (SP2-18)

The additive manifest schema `ordinary-equivalence-receipt-v2` retains the
v1 leg contract and adds a required nonempty, ordered, unique `operations`
roster to each cohort. Each supplied output instead contains UTF-8 JSON
with schema `ordinary-observation-v1`, a declared `supplier` of
`test_scoped` or `installed`, `prestate_sha256` and a nonempty ordered
`steps` array. Each step contains a unique nonempty `id`, SHA-256 digests
of the independently encoded ordinary result, error/result code, gas,
ordinary delta, resulting ordinary state, intermediate transactions/SCRs,
receipt commitments and protocol events (fields `result`, `error_code`,
`gas`, `ordinary_delta`, `ordinary_state`, `intermediate`,
`commitments`, `events` respectively), and `witness` (digest or null).
Empty results are encoded explicitly by the supplier and hashed; absence
of a normative digest is invalid, not an empty result. Ordered output
bytes, including destinations, must be included in the corresponding
supplier encoding. Both sides must use the same encoding and matched
prestate; this reader neither chooses that encoding nor authenticates
the declarations.

The v2 result adds `ordinary_observation` to each pair/mode result, with
separate prestate, operation-sequence and declared-roster equality (matching
incomplete sequences do not qualify), equality for every
normative field, and per-step witness comparison. Witness differences are
diagnostic, not normative failures (Part A §13.2). Missing/nonpassing legs
are not compared. The existing byte-level output comparison is retained.
Synthetic test-scoped observations only exercise this interface. Later
consumers must supply their actual capture/encoding and independently
expected observations under the admitted execution context; declaring
`installed` never grants installed-system qualification or acceptance.

## Capture-side artifact binding

`ordinary_observation_capture.py --manifest capture.json` creates the exact
`ordinary-observation-v1` consumer artifact from a declared
`ordinary-capture-manifest-v1` record. The record contains `supplier`,
`prestate`, the independent ordered `operations` roster and `steps`.
Each step has its `id`, the eight normative fields named above and
`witness`. Unlike the consumer, each normative field and prestate are
artifact objects (`file`, `sha256`); witness is null or an artifact object.
The adapter checks the exact roster, each file identity and its actual bytes,
then emits only the consumer digests. Each artifact is distinct; explicit
zero-byte supplier encodings are permitted, missing artifacts are not. No
producer scope, wire encoding, protocol value or independent oracle is
inferred by this adapter.

## SP2-18 whole-row composition

`sp218_ordinary_package.py` composes the admitted structured receipts for
packages 18.3 through 18.7 and the 18.8 corpus. It pins the exact candidate,
the v2.1.9 reference, dependency locks, distinct package manifests and
admissions, the common 18.2 entrypoint and the separately sealed candidate
and reference runtime/module identities (the reference runtime loads its own
module at `upstream-reference.py:610–618`);
requires every package's exact named-test and source-map binding plus normal
and race named passes with declared installed observations;
enforces the complete A/C, role/config/restart, guardian, ten-family and
recovery rosters; consumes the P17 generator's native counted row output,
binds that artifact and its generated/curated source set to a separate complete
applicability review, and reconciles every ordinary row exactly once to
observed operation IDs; and refuses missing, repeated, protected or
unclassified corpus entries. Receipt
commitments and events retain their required consensus/observable
classifications; intermediate outputs record their actual interface class.
Access-witness presence
is reconciled but witness equality remains diagnostic.

The consumer still does not authenticate a revision, admission, source map or
the `installed` supplier declaration. Those are external inputs to the exact
candidate qualification; a passing composition is neither installed-system
qualification nor row acceptance.
