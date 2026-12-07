# Ordinary network configuration fixture — SP2-19

The containing JSON is the native API wire response verified by
`TestQualSP219OrdinarySDKNetworkConfigFixture`, with synthetic values from
the unchanged upstream `TestStatusMetrics_NetworkConfig`. It is not a runtime
sample or a protocol-format decision.

The detached SDK probes here take that exact fixture in
`W01_CONFIG_FIXTURE` and write the ordinary fields actually represented by
each native consumer to `W01_PROJECTION`. They do not initiate a network
request, sign, submit or construct a transaction. Do not substitute missing
fields or patch candidate SDK source. Copy these probes into isolated scratch
directories with their actual independently verified SDK source and retained
dependency artifacts. The fixture comparator takes the fixture path and
directory containing the six named JSON projections; an observed mismatch
returns nonzero.

Current detached source selection (not product admission):

- Go SDK v1.5.0, commit 4cef581d535fe89f9f020ac866210cc92b603309,
  `data/networkConfig.go`, original go.mod and go.sum; this DTO is stdlib-only.
- Rust SDK v0.66.3, `sdk/core/src/data/network_config.rs`, the existing
  released Serde 1.0.228 / serde_json 1.0.150 lock subset.
- Python SDK v3.1.0, actual `network_config_from_response` from the preserved
  release source with its previously verified ordinary package dependencies.
- TypeScript SDK v16.1.0 exact `src/networkProviders/networkConfig.ts`,
  strict compile with the recorded compiler. The separately retained
  Platform registry and fork v15.4.1 emitted modules are also read as-is; their
  prior independent source/output comparisons remain attached.

No full package compatibility or product admission is inferred from a
successful DTO projection. An observed incompatibility must not be hidden by
the common-field comparison. Exact source, fixture, artifact and output hashes
are retained with the local qualification evidence.
