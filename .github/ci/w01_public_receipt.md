# Offline W01 public receipt receiver

This reads the existing W01 static seal-receiving record (selected source tuple,
manifest/native identities, role/member counts), optional F3 public native
outcome and optional existing W01 linked binary readback. Supply each exact
receipt SHA-256 separately. Run only on already public, retained receipts:

```text
python3 .github/ci/w01_public_receipt.py \
  --static <public-static-receipt> --static-sha256 <sha256> \
  --outcome <public-outcome-receipt> --outcome-sha256 <sha256>
```

The optional `--linked <linked-readback> --linked-sha256 <sha256>` identifies
the producer's existing source and artifact metadata. Source matching alone
does not prove the selected package used that binary. The currently received
public seal/outcome formats do not carry the per-role binary artifact binding
or actual consumed ordinary configuration values; those fields remain null.
Unknown fields are not interpreted. A missing outcome is explicitly null.

The receiver is not a launcher, qualification or admission decision; a
nonzero actual phase result is preserved rather than suppressed. It does not
read configuration files, binaries, live logs or private material. It does
not alter CI, public product output, selectors or gates. Scope is only the
public receipt identity and observed startup evidence already supplied.

## Existing offline native-role loader evidence

When the previously produced public F3 native-role loader seal is available,
the receiver can additionally reconcile it without evaluating configuration,
starting a node, or reading private material. Use the exact digest of that
public seal manifest:

```text
  --native-loader-public-dir <public-native-loader-receipt-directory> \
  --native-loader-seal-sha256 <sha256-of-SHA256SUMS>
```

The directory must contain the existing public `SHA256SUMS`,
`public-stage-summary.json`, `native-loader.log`, and `native-loader.exit`.
Only these four files are read. The original public stage summary can also be
supplied directly as `--static`, with its own exact digest. The receiver
validates the source tuple, manifest/native identities, completed role census,
and public input digests; if an outcome is supplied, it compares the role
sets without publishing labels or raw logs. It never interprets the existing
protected predicates or other unrecognized log fields.

The optional output `offline_native_role_loader_receipt` is distinct from
runtime observations. A legacy log lacking the ordinary projection has a
zero observation count and null values, not zero effective config values.
The test-only native helper `w01OrdinaryRoleEvidence` projects only ordinary
status polling, actual address/validator converter lengths and lookup mode
from the same configuration after native loading, overrides and flags. A
future actual sealed native role receipt producer can append its returned
fields to the existing role receipt line in that same loader action. The
helper does not establish a role, package, binary, or runtime identity itself.
Ordinary component fixtures are not selected role or runtime evidence.

Even a matching role census, ordinary offline projection, or source-bound
linked build is not proof of a selected binary actually used or of live
role-level config consumption. The existing runtime-evidence and runtime
qualification fields remain null. No launcher, test selector, CI workflow,
node CLI, or admission gate is introduced.

## Actual generated public role ordinary loader component

For an explicitly authorized existing sealed offline package, the test-only
`TestQualSP219W01GeneratedRoleOfflineLoader` can exercise the genuine native
configuration loader. Use the exact selected signed node checkout, with no
tracked changes and only the two evidence-only Go test helpers added. Set
`W01_PUBLIC_ROLE_MANIFEST` to that existing public manifest and
`W01_PUBLIC_ROLE_MANIFEST_SHA256` to its separately verified digest. Select
only this test with the approved pinned toolchain. The test parses native
role flags without executing the role command, verifies the selected public
config members before and after loading, and runs the native loader,
overrides and flag application. It does not perform startup admission, open
keys, execute the role command, launch services, or identify a consumed binary.

Retain the actual public test output and exit status, plus the unchanged
public stage summary, in a separate public receipt directory. Hash the three
named members into its `SHA256SUMS` and separately verify that seal. The
receiver accepts the F4 offline public stage summary directly and reconciles
the separate ordinary component:

```text
  --ordinary-loader-public-dir <public-ordinary-loader-receipt-directory> \
  --ordinary-loader-seal-sha256 <sha256-of-SHA256SUMS>
```

The members are `public-stage-summary.json`, `ordinary-role-loader.log` and
`ordinary-role-loader.exit`. The exact manifest and native identities,
selected node commit and tree, consistent test helper identities, public
input digests, and completed role census are reconciled. These actual
offline component values are a separate output, never a selected binary
or runtime observation. Missing runtime outcome and its dependent evidence
remain null.

### Ordinary log rotation consumer boundary extension

An updated evidence-only projected receipt can additionally carry
`ordinary_log_rotation_seconds` and `ordinary_log_rotation_megabytes`
from the native `configureLogLifetime` consumer call after the same loader,
preference overrides and flags. These are the duration and size actually
passed to a local boundary observer implementing the existing file-logging
interface. No file logger is constructed, no log files are opened, and no
runtime role consumption is established. The receiver accepts both values
together for every role of the updated generated ordinary probe, tied to
the same exact helper/source identities. The older four-field generated
receipt remains accepted without adding values or changing its decoded
meaning. This extension is independent of previous immutable seals; it
cannot be applied retroactively to their observed fields.

## Integrated public owning-loader E05 component

The existing F4 integrated public loader receipt (same
`drwa-public-loader-receipt-v1` artifact with its typed `e05` observations)
can be received as a separate offline component. Supply the independently
verified receipt and subject manifest digests:

```text
  --integrated-loader-receipt <public-loader-receipt.json> \
  --integrated-loader-receipt-sha256 <sha256> \
  --integrated-loader-manifest <exact-public-subject-manifest> \
  --integrated-loader-manifest-sha256 <sha256>
```

If the subject differs from the existing static package, also supply the
exact original manifest with its independent digest:

```text
  --integrated-loader-origin-manifest <exact-original-manifest> \
  --integrated-loader-origin-manifest-sha256 <sha256>
```

The original must match the static package identity. The distinct subject
must have the same public source member bytes and node source/tree and role
input selections as the original, but carries its own manifest, native
identity, Deploy source and filegen artifact identities. No observation is
backdated to the static package. This supports the retained F4 test-only
public-mirror receipt without assigning it the original package identity.

The receiver reads only the supplied JSON artifacts, not files referenced
by their paths. The public member roster, source and overlay identities,
main-config role groups, and native source-field and typed point records
are reconciled. It projects public ordinary configuration data and the
producer's already-observed typed values without executing or independently
evaluating predicates. Role labels and local paths are not emitted. The
output `offline_integrated_public_loader_receipt` is optional and separate
from previous native/ordinary loader and actual startup observations.
Source admission, runtime qualification, and previously missing effective
runtime evidence remain null. Older input modes and results are unchanged.

## D16 native-owner aggregate static intake (not admission)

For an independently supplied public JSON object in F4's existing Go
`d16qualification.BoundObservation` shape, optionally supply its own exact
SHA-256 and the exact same selected static package manifest and SHA-256:

```text
  --d16-manifest <public-manifest.json> --d16-manifest-sha256 <sha256> \
  --d16-bound-observation <public-bound-observation.json> \
  --d16-bound-observation-sha256 <sha256>
```

Repeat the observation/digest pair for multiple independently supplied
count-only projections. Only those JSON files are read; there is no native
process or raw log handling. The outer and inner schema are the native
`BoundObservation` and `drwa-d16-native-owner-qualification-v1` contracts.
The W01 Python boundary mechanically checks their public source, manifest,
role, startup-record, main-config and binary-member metadata against the
existing W01 subject. This is **not** execution of native `BindManifest`,
proof that it was called, or proof of actual binary execution. No manifest
member paths are followed. The producer may extend the existing ten class
count fields from unavailable to observed; their reported numbers remain
explicitly declared, not actual observations inferred by W01. The additive native
`class_scopes` contract is also preserved as separate declared owner/scope/unit,
shard/root-field/basis, completeness and count metadata. It never fills a
whole-class total or aggregates replicas. Absent scope data remains null.

The optional `offline_d16_owner_aggregate_intake` output retains each
receipt digest, phase/time coordinate, role binding digest, member hashes,
all ten declared typed class dispositions and any native phase aggregate
count. Root/hash/nonce values (as distinct from the root-field label), raw role
labels and private data are not
projected. With the existing separately supplied public `--outcome` W01
receipt, it also reports whether the role appears in that public receipt
and its existing per-role log-hash-list digest. That does **not** establish
that the supplied aggregate bytes came from that log or executing role.

The authenticated role-local transport, native binder execution, actual
qualified build execution, actual owner observations, source admission and
runtime qualification fields remain null. This input is unqualified/static
intake only, not an actual D16 receipt, a fresh-path decision, source
admission or M1/M7/O-T1/O-T3 runtime/source/loader evidence. Existing source,
loader, ordinary and runtime receipt fields are unchanged; absent input
adds no component. No operator, state, admission or startup code is changed.

### F1 operator public role-log association (not authenticated transport)

With the already received D16 bound observation(s), the W01 receiver can
also consume the F1 `drwa-d16-operator-role-log-handoff-v1` public
association. Supply the independent digest of each exact handoff JSON:

```text
  --d16-operator-role-log-handoff <public-handoff.json> \
  --d16-operator-role-log-handoff-sha256 <sha256>
```

The binding joins the exact already received bound observation digest and
its selected manifest/package/source and role membership. The selected
role-log leaf is metadata only; its digest is retained without opening it.
The optional independent, already-public role-log digest inventory can
add exact digest membership reconciliation without any live data:

```text
  --d16-public-role-log-receipt <public-role-log-digest-receipt.json> \
  --d16-public-role-log-receipt-sha256 <sha256>
```

An already supplied W01 outcome with the identical receipt digest may
also be used for that membership comparison. If no exact matching public
receipt is available, reconciliation remains null. The optional
`operator_role_log_associations` list retains only the receipt and binding
digests and the explicit false/null dispositions; without handoffs the
existing output shape is unchanged. The publisher grant and native public
payload digests are F1 declarations: no native payload is independently read
or retained. Neither association, digest membership, nor the existing
static native intake establishes grant acceptance, authenticated role
transport, actual output origin, qualification, or source admission.

### Additive F4 native M8/E05 and retention declarations

The same bound observation input also carries the final F4 additive native
fields when its producer supplies them. No new receipt, path or invocation
is needed. They are projected on the **individual** bound declaration:

- `declared_original_ownership`: `pre_genesis_account` phase; the native
  source-kind and owner labels, applicability/disposition and per-origin
  class relationships, all ten native class-relationship rows, and the
  three native observation booleans at their declared shard. W01 keeps
  explicit non-applicability, unknown, and existing native empty-class
  declaration distinct. It neither infers a complete persisted-origin
  roster from constructed units nor converts relationships into counts.
  The replay-archive dispositions `observed_empty_replay_archive_scope` and
  `observed_nonempty_replay_archive_scope` are accepted only on the native
  `DRWAReplayHistory` / `nativeDRWAReplayHistory` origin with applicability
  `observed_owner`, the one combination the native owner emits.
- `declared_minimum_genesis`: `canonical_genesis` phase; declared public
  canonical metachain owner digests, numeric operands and selection comparisons,
  nullable action-class and reserved-manager results and optional budget
  values. The receiver does not independently identify the role's shard or
  validate committed state.
- `declared_effective_activation`: `pre_genesis_account` phase; declared
  typed loaded configuration coordinates, per-flag entries, consumer
  comparison fields and nullable header-time owner result. W01 neither
  computes these predicates nor assigns executed-block, first-enforcement
  or transition evidence.
- `declared_retention_snapshot_sha256`: `post_startup` phase; the existing
  native owner's public `hex32` durable envelope digest, associated with the
  named native retained ACK reference scope in the same declaration. This
  is **not** a blockchain state root or a whole-class count.

Older observations without these optional fields retain their exact output
shape. Nullable fields stay null. Declarations remain individually linked
to their original role binding and receipt digest with no aggregation across
roles, phases, or root domains. Native binder execution, authenticated role
transport, actual owner observation, source admission and runtime
qualification remain unknown. The F1 public handoff association is unchanged.

### Native fresh CEB aggregate declaration (unqualified static intake)

When the separately supplied exact bound observations and F1 public role-log
associations have already been reconciled, W01 may additionally retain the
existing operator's `fresh_ceb_disposition` native request and native result
JSON digests:

```text
  --d16-native-aggregate-request <public-request.json> \
  --d16-native-aggregate-request-sha256 <sha256> \
  --d16-native-aggregate-result <public-native-result.json> \
  --d16-native-aggregate-result-sha256 <sha256>
```

The existing operator's public request contains the exact selected manifest
bytes and public count-only observation bytes. W01 compares their digests to
the previously received manifest and complete original-store/account role-phase
associations; it retains only the request/result digests, per-input association
digests, and native result's typed declared counts. It does not read a role log
or retain embedded bytes, run the native command, recompute the native outcome,
or determine a fresh-path decision. The CEB result adapter accepts only this exact result shape.

The native result itself does not authenticate its originating request or actual
role output. Accordingly, request/result origin, authenticated transport, actual
owner observations, runtime qualification and source admission remain null.
Absent the additional exact receipt pair, all existing receipt outputs are
unchanged. Future aggregate formats require an explicit producer-defined adapter;
they do not acquire acceptance merely by using these shared input bindings.


### Stable ten-class native fresh inventory declaration

The same existing request/result pair also accepts the native
`fresh_inventory_disposition` operation with exactly the native result shapes:
`drwa-d16-fresh-inventory-disposition-v1` without `authority_version_parts`
(Rounds 22-28), v1 with the parts and one `technical_root_writer_census`
(Round 29 on), and `drwa-d16-fresh-inventory-disposition-v2` with the parts and
separate `technical_root_writer_code_census` and
`technical_root_writer_installation_census`. Any other schema, part roster or
census field set is refused. The shared request
binding is unchanged. The native result additionally binds the exact Node
commit/tree and Deploy commit, the required sealed role count, the ten fixed
native class Count fields, and the native `all_classes_declared` boolean.
The two authority part Counts and each writer census (command, output digest,
result text and due row) are retained verbatim as declarations; the census is
not re-run or judged, and the technical-root effectivity part must equal the
class Count the native result copies into it. The current shape is pinned to
the native Go structs by a repeat test.

W01 retains these as declared evidence only. Observed zero remains zero,
unavailable count/presence remains null, and the supplied reason and
`all_classes_declared` value are preserved without re-evaluating native
class completion, combining counts, inferring state, or selecting a path.
The CEB adapter remains compatible; no additional CLI option or native
operation dispatch was introduced. Actual origin, source admission,
authenticated transport and runtime qualification remain null.
