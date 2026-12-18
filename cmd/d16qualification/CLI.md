# D16 public qualification binder

This is the offline, qualification-only entry for the native
`d16qualification.BindManifest` function. It is not a node command, origin
attestation, admission decision or file/log collector.

Build the separate command from the exact selected signed Node source:

    go build -tags drwa_d16_qualification ./cmd/d16qualification

The executable takes no command-line arguments. Its stdin must be one JSON
object with four fields:

- `manifest_bytes_base64`: standard padded base64 of the independently supplied
  exact sealed manifest bytes, including any whitespace and terminal newline.
- `observation_bytes_base64`: standard padded base64 of one independently
  supplied already-public native Observation JSON object, not a formatter line,
  raw role log or BoundObservation.
- `expected_manifest_sha256`: lowercase hex SHA-256 of the exact manifest bytes.
- `expected_native_identity`: lowercase hex expected sealed native identity.

Supply these fields from the existing admitted owner's public evidence only.
The command does not open a path, follow manifest members, gather observations,
invoke the node, or authenticate role evidence. The existing pure binder checks
the explicit immutable package/role/member declarations. The typed Observation
must round-trip without omission, addition or modification of its JSON values.

On success stdout is exactly one compact native `BoundObservation` JSON object
followed by one LF. Use these unmodified output bytes for the F1 public handoff
and W01 intake. Their separate source association and qualification are not
established by the command. On failure the command returns nonzero and only a
fixed diagnostic on stderr; there is no qualification result.

## Complete fresh-path CEB disposition

The same offline entry additionally accepts the single JSON request operation
`fresh_ceb_disposition`, with the same exact manifest and native digest fields,
and `observations_bytes_base64` (array of independently associated already-public
native Observation JSON bytes). Do not supply a single observation in this
mode. The existing strict typed reader and binder are applied to each item.

Each sealed role must contribute its original-store and pre-genesis-account
observations, including the new native joined CEB role scope emitted only when
the actual original acquisition and complete empty account root agree.
Metachain rows identify canonical version ownership; execution-shard rows
identify replica/retention coverage. The join requires all sealed role pairs
and the selected three-shard-plus-metachain coverage. A missing complete
owner/phase leaves `declared_canonical_versions` unavailable, not zero; only
a complete fresh join declares zero canonical versions, never a sum of replicas.

The result is the typed `FreshCEBDisposition` JSON declaration. As with the
single binder, independent actual role/source association, exact eligible
manifest/role roster, admission and qualification are separate. It does not
select a fresh path, authenticate origins, read state or infer nonempty totals.

## Complete fresh-path restriction disposition

The same exact public owner input list also supports operation
`fresh_restriction_disposition`. It independently joins the complete original
roles through the native restriction scopes; this does not require CEB class
completion. The new joined role scope distinguishes token restriction sources
on metachain from canonical holder restrictions on their execution shard.
Each domain requires the complete native account root and original store.
Token replicas and retained historical proof are coverage, not an additional
restriction count. All sealed roles and every selected shard must agree.

The output is `FreshRestrictionDisposition`; its
`declared_canonical_restrictions` remains unavailable/null if any required
role/domain is missing. An observed empty source union is distinct from an
inferred nonempty total. `canonical_source_shards` is the number of complete
distinct canonical source domains, not an aggregation of replica records.
The CEB operation and its output are unchanged.

## Stable ten-class fresh inventory disposition

The unified operation is `fresh_inventory_disposition`, using the same
manifest digest, expected native identity and independently associated public
`observations_bytes_base64` list. The original single-observation binder and
two per-class operations remain compatible.

The result is `FreshInventoryDisposition`, schema
`drwa-d16-fresh-inventory-disposition-v2`. It includes exact package/source
identities, required sealed role count, the ten fixed native `classes` fields
(each uses the existing Count shape), and `all_classes_declared`. The latter
is true only if every class has an observed complete fresh-set count; it is
not admission, origin, fresh-path selection or qualification.
`authority_version_parts` keeps technical-root effectivity unavailable, never
zero, and reports two separate static source censuses: technical-root writer
code present, and writer installation (v2; v1 had one "no writer" census).

The two existing metachain intent/creation counts are retained only from their
actual canonical source observations. CEB and restriction use their unchanged
class-specific joins. ACK joins canonical application source roles, metachain
credit/retention scope and all original stores; retained proofs and replicas
are not counted again. No populated count is inferred. Missing/unavailable
source evidence remains null independently for each class, even when another
class is complete. No state path, role-origin authentication, runtime control,
or new provenance is supplied by this command.

## M8 public descriptor construction (development baseline)

The same offline stdin/stdout tool accepts operation `m8_public_registry`
with one `m8_public_registry` object containing `Registry` and `Catalogue`
(base64 public member bytes), `Bounds` (independently supplied P1 construction
bounds), `Schema` (exact ID and version), and optional `CompareTo` (an exact
second reference). No manifest/observation fields are used for this operation.

The tool constructs the bounded native Batch public registry, returns the
exact descriptor with its catalogue construction and raw-member SHA-256
identities, and, if asked, reports whether a direct declared edge has
structural inclusion. Schema lookup and compatibility are descriptive and
never choose a latest version. They do not execute a codec or public rule,
confer mutation permission, validate release provenance, support a production
profile or qualify genesis/authority. The result explicitly identifies
development structural readback, not release acceptance. The tool accepts
no filesystem input and never opens node state or network services.

For explicit public-only member construction, the same operation accepts
`Declaration` and `ConstructionBounds` in place of `Registry` and
`Catalogue`. The declaration contains the typed descriptor data and ordered
public commitment/reference rule declarations, including their exact typed
public parameter representations; root rules are not supported by this
construction. The bounds include the existing `Bounds` (which must match)
and independent parameter count/value-byte limits. Empty logical sequences
use the typed readback's null representation. The response includes
`ConstructedMembers` and the exact `PublicDeclaration`, after native
construction and round-trip equality. For existing bytes, supplying
`ConstructionBounds` without a declaration requests the same public-only
catalogue readback; the original read-only operation is unchanged when
these optional fields are absent. Rule bodies are not executed and the
named technical contracts remain declarations, not release approval.

Optional `OrdinaryMetadata` supplies an explicit candidate schema field ID
for any of the six existing native `Name`, `Creator`, `Royalties`, `Hash`,
`Attributes`, and `URIs` metadata members. The response supplies the source
DTO/display representation, exact registry and catalogue member identities,
and any exact selected descriptor. Unselected and unavailable IDs remain
explicit; a returned descriptor is a candidate join only, not a verified
codec, commitment/reference rule, writer binding or production selection.
No metadata values, account state or additional network query are read by
this operation. The existing address display owner uses the same ordinary
metadata projection independently of qualification.

The metadata source readback also includes the generated native protobuf
field framing and ordinary address JSON field representation. For explicitly
selected fields, it returns the existing immutable catalogue's declared codec
and, where appropriate, commitment/reference profile and public rule kind.
These are descriptive declarations; their presence does not assert that a
native display field implements the selected logical codec or rule.

The ordinary metadata readback also lists the native producer operation names,
source owner symbols and the six catalogue-relevant native field relationships.
This is the existing ordinary producer catalogue, not a selected logical schema,
operation authorization, permission to mutate metadata or proof of a runtime
effect. It does not add fields to any active release.

The detached readback reports the native ordinary royalty integer domain and
its generated protobuf value/field widths and decimal display width. The native
maximum is sourced from the existing core constant; no DRWA economic bounds,
mutation class, indexing or release schema selection are inferred.

Optional `OrdinaryOutput` names one existing source (`log`, `event`, or
`receipt`) and an explicit `Fields` mapping from native Go field names to
candidate schema field IDs. This additive detached readback reports native
protobuf and ordinary API JSON shapes, existing display owners and exact
selected declaration relationships. Missing/unselected descriptors remain
distinct. It reads no log, receipt, transaction or account data; ordinary
output shapes do not constitute an approved DRWA public disclosure schema.

The ordinary output source readback additionally identifies the existing
LogEntry-to-Event projection, the eight direct native metadata event sources
(for `event`) or the two direct ordinary shard receipt sources (for `receipt`).
Their field/topic roles are source facts only; no values or DRWA public-event
selection, actual emission, receipt accounting result or disclosure permission
are inferred. Other event and receipt sources remain outside this scoped
ordinary catalogue.

The optional `OrdinaryMetadata.NativeWireBounds` supplies explicit raw native
maxima for an independent metadata protobuf size measurement: nonce, royalties,
each singular bytes width, URI occurrence count and per-entry width. Readback
returns the same supplied maxima, the calculated per-field encoded sizes and
total, and whether the arithmetic is representable as uint64. This calculation
does not infer native widths from logical schema descriptors, choose a limit,
verify admission, or include the enclosing token message. A nonrepresentable
calculation has no partial size.

The optional `OrdinaryMetadata.PublicDisclosure` accepts an explicit candidate
revision and caller-supplied exact already-public document bytes in detached
development. It returns the candidate native Attributes bytes (one native
Batch element carrying a fixed big-endian uint64 revision), exact SHA-256
byte identity and byte count, without echoing the document. These are
construction vectors for the selected semantic direction, not an adopted
public commitment rule, release revision range, content/policy verification,
URI, actual programme document or publication-access mechanism.

The optional `OrdinaryMetadata.PublicName` supplies an explicit candidate
bijection between logical enum IDs and exact already-public native label
bytes, and a candidate selected enum ID. It returns compilation/selection
presence, exact sorted enum IDs, selected native bytes, maximum value and
native Name-field wire sizes, and whether the selected Name declaration
has the same enum IDs. Identity correspondence is not a qualified native
codec, publication policy, token-name validity, or actual programme label
selection. No case, whitespace or display normalization is applied.

An optional `OrdinaryMetadata.PublicName.CompareTo` identifies a second
candidate schema version, explicitly mapped Name field and exact label
mapping. The finite native codec comparison is performed only when both
supplied enum ID sets correspond to their declared fields. It verifies
directed preservation of each source logical identity's exact native byte
value, not merely ID inclusion. It does not declare or approve a whole
schema compatibility edge.

The optional top-level M8 registry request `BootstrapPublicLabels` supplies
separate explicit vocabulary/selection pairs for native token-definition
`TokenName` and `TickerName`. It reuses the existing ordinary native grammar
and measures exact field contributions using generated `ESDTDataV2.Size`.
An optional caller-supplied effective maximum name length is reported
separately; an absent maximum remains unknown. No definition is created,
no identifier is generated, and the result does not establish actual
programme values, configuration, policy or registration admission.

The optional `OrdinaryMetadata.PublicReferences` provides explicit logical
publication reference identity/version to exact already-public native bytes
mappings and a selected ordered reference list. It returns the selected
native URI byte sequence, exact generated field contribution, maximum
mapped value width and the selected declaration's reference profile identity
when present. No source origin, template, syntax rule, admission, release
cardinality or actual value is inferred; no URL is fetched or resolved.

An optional `OrdinaryMetadata.CreatorMeasurement` consumes explicit candidate
converter parameters and detached native bytes. The existing ordinary factory
and converter measure native value/field widths and displayed width; encoding
and exact round-trip observations are separate. No creator identity, configured
file data, effective converter, admitted width or production policy is returned.

Decision238 selects an exact SP2 synthetic publication source. A caller may
include `SP2PublicationSource: {}` inside `m8_public_registry` to read its
embedded, hash-bound programme and two document-version material. Its output
is separately scoped from the requested registry descriptor: it never modifies
the earlier Decision230 detached members or treats that example's absent
Hash/URI as a broader prohibition. It reports the supplied source identity,
native bootstrap/nonce labels, document byte identity, native revision and
exact single-version URI field measurements; optional
`EffectiveMaxTokenNameLength` is a caller-supplied measurement input, not
a default. There is no file/network acquisition, actual deployment identity,
normative release rule, authority or qualification claim.
