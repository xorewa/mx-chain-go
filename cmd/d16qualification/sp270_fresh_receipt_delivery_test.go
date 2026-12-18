//go:build drwa_d16_qualification

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/process/drwa/d16qualification"
	"github.com/stretchr/testify/require"
)

// SP2-70 test-scoped supplier for the SP2-10 public count/root interface.
// This is an offline report fixture, not an observation of a native process,
// a real manifest, a fresh-path decision, or any authority selection. The
// native count producer is used solely with the detached fresh root fixture.
type sp270ReportFixture struct {
	request bindingRequest
	rows    []d16qualification.Observation
}

func sp270Fixture(t *testing.T) sp270ReportFixture {
	t.Helper()
	var f sp270ReportFixture
	native, startup, binary := strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("c", 64)
	validatorMain, observerMain := strings.Repeat("d", 64), strings.Repeat("e", 64)
	member := func(digest string) map[string]any { return map[string]any{"sha256": digest, "bytes": 3} }
	shards := []uint32{0, 1, 2, core.MetachainShardId}
	roles := make([]map[string]string, 0, 8)
	at := time.UnixMilli(1720000000123)
	for i, shard := range shards {
		for _, kind := range []struct {
			prefix, main string
		}{{"validator", validatorMain}, {"observer", observerMain}} {
			role := fmt.Sprintf("%s%d", kind.prefix, i)
			roles = append(roles, map[string]string{"id": role})
			binding := d16qualification.Binding{Role: role, StartupRecordSHA256: startup,
				MainConfigSHA256: kind.main, ReleaseBinarySHA256: binary}
			original := d16qualification.OriginalStore(binding, at, 0)
			root := bytes.Clone(common.EmptyTrieHash)
			account := d16qualification.PreGenesis(binding, at.Add(time.Second), root, 0)
			scopes, intents, creation := drwa.D16OriginalAccountInventory(shard, root, true)
			require.NotEmpty(t, scopes)
			account.ClassScopes = scopes
			if intents != nil {
				account.Classes.Intents = *intents
			}
			if creation != nil {
				account.Classes.ImmutableCreation = *creation
			}
			// Reuse the SP2-10 detached declaration shape in
			// ordinaryFreshReportSupplier (main_test.go). These are
			// fixture origins, not observations or native source evidence.
			ids := []string{}
			for _, scope := range account.ClassScopes {
				if !slices.Contains(ids, scope.ClassID) {
					ids = append(ids, scope.ClassID)
				}
			}
			origins := []d16qualification.OriginalOriginDisposition{
				{UnitKind: "fixture-account-root", Owner: "fixture-root-owner", Applicability: "observed_owner",
					Disposition: "observed_empty_native_account_scope", ClassIDs: ids, ClassRelationship: "source_mapped_scopes"},
				{UnitKind: "fixture-original-storage", Owner: "fixture-storage-owner", Applicability: "configured_original_database",
					Disposition: "observed_empty_original_store_scope", ClassIDs: ids, ClassRelationship: "source_mapped_scopes"},
				{UnitKind: "DRWAReplayHistory", Owner: "nativeDRWAReplayHistory", Applicability: "observed_owner",
					Disposition: "observed_empty_replay_archive_scope", ClassIDs: []string{"pending_work", "replay"}, ClassRelationship: "source_mapped_scopes"},
				// The retention owner is installed after pre-genesis; the
				// original declaration must leave its placement unresolved.
				{UnitKind: "DRWAFinalityEvidenceRetentionUnit", Owner: "nativeFinalityEvidenceRetention",
					Applicability: "unknown", Disposition: "unknown", ClassIDs: []string{"ACKs"}, ClassRelationship: "source_mapped_scopes"},
			}
			account.OriginalOwnership = &d16qualification.OriginalOwnershipDeclaration{
				ShardID: shard, OriginalStoreObservedEmpty: true, AccountRootObservedEmpty: true, NativeStorageRosterObserved: true,
				Origins: origins, Classes: d16qualification.OriginalOwnershipClasses(account.Classes, origins),
			}
			// Detached installation receipt, matching the existing SP2-10
			// test supplier. No real retention observation is claimed.
			installation := d16qualification.RetentionInstallation(binding, at.Add(2*time.Second),
				"DRWAFinalityEvidenceRetentionUnit", &d16qualification.RetainedACKEvidence{
					Snapshot: d16qualification.RetentionSnapshotDigest(sha256.Sum256([]byte("[]"))),
					Scope: d16qualification.ObservedScope("ACKs", "drwaFinalityEvidenceRetention",
						"native_retained_registration_ACK_references", "distinct_registration_references", shard,
						"retention_snapshot_sha256", "durable_native_retention_envelope", 0),
				})
			f.rows = append(f.rows, original, account, installation)
		}
	}
	raw, err := json.Marshal(map[string]any{
		"schema":                  "f3-sealed-localnet-manifest-v1",
		"node":                    map[string]string{"commit": strings.Repeat("1", 40), "tree": strings.Repeat("2", 40)},
		"native_package_identity": map[string]string{"sha256": native},
		"frozen_operator":         map[string]string{"canonical_deploy_commit": strings.Repeat("3", 40)},
		"roles":                   roles,
		"members": map[string]any{
			"node/config/drwa-startup-record.json": member(startup),
			"node/node":                            member(binary),
			"node/config/config_validator.toml":    member(validatorMain),
			"node/config/config_observer.toml":     member(observerMain),
		},
	})
	require.NoError(t, err)
	sum := sha256.Sum256(raw)
	f.request = bindingRequest{Operation: "fresh_inventory_disposition", ManifestBytes: raw,
		ExpectedManifest: hex.EncodeToString(sum[:]), ExpectedNative: native}
	return f
}

func (f sp270ReportFixture) report(t *testing.T, rows []d16qualification.Observation) (d16qualification.FreshInventoryDisposition, []byte) {
	t.Helper()
	req := f.request
	for _, row := range rows {
		raw, err := json.Marshal(row)
		require.NoError(t, err)
		req.Observations = append(req.Observations, raw)
	}
	in, err := json.Marshal(req)
	require.NoError(t, err)
	var out bytes.Buffer
	require.NoError(t, bind(bytes.NewReader(in), &out))
	require.True(t, bytes.HasSuffix(out.Bytes(), []byte("\n")))
	require.Equal(t, 1, bytes.Count(out.Bytes(), []byte("\n")))
	var got d16qualification.FreshInventoryDisposition
	require.NoError(t, json.Unmarshal(out.Bytes(), &got))
	require.Equal(t, d16qualification.FreshInventorySchema, got.Schema)
	require.Equal(t, req.ExpectedManifest, got.ManifestSHA256)
	require.Equal(t, req.ExpectedNative, got.NativePackageSHA256)
	require.Equal(t, strings.Repeat("1", 40), got.NodeCommit)
	require.Equal(t, strings.Repeat("2", 40), got.NodeTree)
	require.Equal(t, strings.Repeat("3", 40), got.DeployCommit)
	require.EqualValues(t, 8, got.RequiredRoles)
	require.False(t, got.AllClassesDeclared)
	var shape struct {
		Classes               map[string]d16qualification.Count `json:"classes"`
		AuthorityVersionParts map[string]json.RawMessage        `json:"authority_version_parts"`
	}
	require.NoError(t, json.Unmarshal(out.Bytes(), &shape))
	require.Len(t, shape.Classes, 10)
	require.Len(t, shape.AuthorityVersionParts, 4)
	require.Contains(t, shape.AuthorityVersionParts, "programme_authority_versions")
	require.Contains(t, shape.AuthorityVersionParts, "technical_root_effectivity")
	require.Contains(t, shape.AuthorityVersionParts, "technical_root_writer_code_census")
	require.Contains(t, shape.AuthorityVersionParts, "technical_root_writer_installation_census")
	require.NotContains(t, shape.AuthorityVersionParts, "technical_root_writer_census")
	require.Equal(t, got.Classes.AuthorityVersions, got.AuthorityVersionParts.TechnicalRootEffectivity)
	require.Equal(t, "canonical_technical_root_effectivity_writer_not_installed", got.Classes.AuthorityVersions.Reason)
	require.Equal(t, "writer code present", got.AuthorityVersionParts.TechnicalRootWriterCode.Result)
	require.Equal(t, "SP2-56", got.AuthorityVersionParts.TechnicalRootWriterCode.DueRow)
	require.Equal(t, "writer not installed; not reachable from a production path",
		got.AuthorityVersionParts.TechnicalRootWriterInstallation.Result)
	require.Equal(t, "SP2-56", got.AuthorityVersionParts.TechnicalRootWriterInstallation.DueRow)
	// Distinguish an explicitly unavailable count on the wire from an
	// omitted field. The receipt has neither a numeric zero nor a false
	// presence flag for evidence that has not been observed.
	var fields struct {
		Classes map[string]map[string]json.RawMessage `json:"classes"`
		Parts   map[string]map[string]json.RawMessage `json:"authority_version_parts"`
	}
	require.NoError(t, json.Unmarshal(out.Bytes(), &fields))
	for id, count := range shape.Classes {
		if count.Availability == "unavailable" {
			require.Equal(t, "null", string(fields.Classes[id]["count"]), id)
			require.Equal(t, "null", string(fields.Classes[id]["present"]), id)
		}
	}
	for id, count := range map[string]d16qualification.Count{
		"programme_authority_versions": got.AuthorityVersionParts.ProgrammeVersions,
		"technical_root_effectivity":   got.AuthorityVersionParts.TechnicalRootEffectivity,
	} {
		if count.Availability == "unavailable" {
			require.Equal(t, "null", string(fields.Parts[id]["count"]), id)
			require.Equal(t, "null", string(fields.Parts[id]["present"]), id)
		}
	}
	return got, bytes.Clone(out.Bytes())
}

func sp270ClassCounts(c d16qualification.Classes) map[string]d16qualification.Count {
	return map[string]d16qualification.Count{
		"intents": c.Intents, "CEBs": c.CEBs, "authority_versions_and_threshold_effectivity": c.AuthorityVersions,
		"immutable_creation_properties": c.ImmutableCreation, "pending_work": c.PendingWork, "restrictions": c.Restrictions,
		"ACKs": c.ACKs, "replay": c.Replay, "parser_references": c.ParserReferences,
		"continuation_entitlements": c.ContinuationEntitlements,
	}
}

func sp270RequireUnknown(t *testing.T, c d16qualification.Count) {
	t.Helper()
	require.Equal(t, "unavailable", c.Availability)
	require.Nil(t, c.Count)
	require.Nil(t, c.Present)
	require.NotEmpty(t, c.Reason)
}

func sp270RequireObservedEmpty(t *testing.T, count d16qualification.Count) {
	t.Helper()
	require.Equal(t, "observed", count.Availability)
	require.NotNil(t, count.Count)
	require.Zero(t, *count.Count)
	require.NotNil(t, count.Present)
	require.False(t, *count.Present)
	require.Empty(t, count.Reason)
}

func sp270RequireCompleteFixtureShape(t *testing.T, c d16qualification.Classes) {
	t.Helper()
	for id, count := range sp270ClassCounts(c) {
		switch id {
		case "intents", "CEBs", "immutable_creation_properties", "restrictions", "ACKs",
			"pending_work", "replay", "parser_references", "continuation_entitlements":
			require.Equal(t, "observed", count.Availability, id)
			require.NotNil(t, count.Count, id)
			require.Zero(t, *count.Count, id)
			require.NotNil(t, count.Present, id)
			require.False(t, *count.Present, id)
			require.Empty(t, count.Reason, id)
		default:
			sp270RequireUnknown(t, count)
		}
	}
}

// All sixteen original/account receipts remain individually required even
// when a second role covers the same domain. The eight later installation
// receipts are independently required for ACKs. Transport ordering must not
// change the exact detached report.
func TestQualSP270FreshReceiptDeliveryMatrix(t *testing.T) {
	fixture := sp270Fixture(t)
	baseline, baselineBytes := fixture.report(t, fixture.rows)
	sp270RequireCompleteFixtureShape(t, baseline.Classes)
	sp270RequireObservedEmpty(t, baseline.AuthorityVersionParts.ProgrammeVersions)
	reversed := append([]d16qualification.Observation(nil), fixture.rows...)
	for l, r := 0, len(reversed)-1; l < r; l, r = l+1, r-1 {
		reversed[l], reversed[r] = reversed[r], reversed[l]
	}
	got, raw := fixture.report(t, reversed)
	require.Equal(t, baseline, got)
	require.Equal(t, baselineBytes, raw)
	interleaved := make([]d16qualification.Observation, 0, len(fixture.rows))
	for phase := 2; phase >= 0; phase-- {
		for i := phase; i < len(fixture.rows); i += 3 {
			interleaved = append(interleaved, fixture.rows[i])
		}
	}
	_, raw = fixture.report(t, interleaved)
	require.Equal(t, baselineBytes, raw)
	for i, row := range fixture.rows {
		t.Run(row.Binding.Role+"/"+row.Phase, func(t *testing.T) {
			incomplete := append([]d16qualification.Observation(nil), fixture.rows[:i]...)
			incomplete = append(incomplete, fixture.rows[i+1:]...)
			report, _ := fixture.report(t, incomplete)
			if row.Phase == d16qualification.RetentionInstallationPhase {
				sp270RequireUnknown(t, report.Classes.ACKs)
				require.Equal(t, "complete_fresh_ack_retention_installation_unavailable", report.Classes.ACKs.Reason)
				for id, count := range sp270ClassCounts(report.Classes) {
					if id != "ACKs" {
						require.Equal(t, sp270ClassCounts(baseline.Classes)[id], count, id)
					}
				}
				require.Equal(t, baseline.AuthorityVersionParts, report.AuthorityVersionParts)
				return
			}
			for _, count := range sp270ClassCounts(report.Classes) {
				sp270RequireUnknown(t, count)
			}
			sp270RequireUnknown(t, report.AuthorityVersionParts.ProgrammeVersions)
		})
	}
}

// Completeness is a separate fact for each supported report class. Remove
// one ordinary source section while retaining every other report section.
func TestQualSP270FreshReceiptClassIndependence(t *testing.T) {
	fixture := sp270Fixture(t)
	baseline, _ := fixture.report(t, fixture.rows)
	sp270RequireCompleteFixtureShape(t, baseline.Classes)
	sp270RequireObservedEmpty(t, baseline.AuthorityVersionParts.ProgrammeVersions)
	for _, tc := range []struct {
		class, role string
	}{
		{"CEBs", "observer0"},
		{"restrictions", "observer1"},
		{"ACKs", "validator2"},
		{"intents", "observer3"},
		{"immutable_creation_properties", "validator3"},
		{"pending_work", "validator0"},
		{"replay", "observer2"},
		{"parser_references", "validator1"},
		{"continuation_entitlements", "observer3"},
	} {
		t.Run(tc.class, func(t *testing.T) {
			rows := append([]d16qualification.Observation(nil), fixture.rows...)
			removed := 0
			for i := range rows {
				if rows[i].Binding.Role != tc.role || rows[i].Phase != "pre_genesis_account" {
					continue
				}
				original := rows[i].ClassScopes
				rows[i].ClassScopes = nil
				for _, scope := range original {
					if scope.ClassID == tc.class {
						removed++
						continue
					}
					rows[i].ClassScopes = append(rows[i].ClassScopes, scope)
				}
			}
			require.Positive(t, removed)
			report, _ := fixture.report(t, rows)
			expected := sp270ClassCounts(baseline.Classes)
			for id, count := range sp270ClassCounts(report.Classes) {
				if id == tc.class {
					sp270RequireUnknown(t, count)
				} else {
					require.Equal(t, expected[id], count, id)
				}
			}
		})
	}
	// Each native family is an independent source section for immutable
	// creation descriptors. Check all seven, not just one example family.
	for _, family := range []string{core.FungibleESDT, core.NonFungibleESDTv2, core.SemiFungibleESDT, core.MetaESDT,
		core.DynamicNFTESDT, core.DynamicSFTESDT, core.DynamicMetaESDT} {
		t.Run("native-family/"+family, func(t *testing.T) {
			rows := append([]d16qualification.Observation(nil), fixture.rows...)
			removed := 0
			for i := range rows {
				if rows[i].Binding.Role != "observer3" || rows[i].Phase != "pre_genesis_account" {
					continue
				}
				original := rows[i].ClassScopes
				rows[i].ClassScopes = nil
				for _, scope := range original {
					if scope.Scope == "native_metachain_esdt_creation_definition_"+family {
						removed++
						continue
					}
					rows[i].ClassScopes = append(rows[i].ClassScopes, scope)
				}
			}
			require.Equal(t, 1, removed)
			report, _ := fixture.report(t, rows)
			sp270RequireUnknown(t, report.Classes.ImmutableCreation)
			for id, count := range sp270ClassCounts(report.Classes) {
				if id != "immutable_creation_properties" {
					require.Equal(t, sp270ClassCounts(baseline.Classes)[id], count, id)
				}
			}
		})
	}
}

// D16 requires actual absent state evidence. Test-scoped nonempty/unfinished
// source reports must not be represented as an observed empty deployment.
// These are independent report fixtures, not a migration or authority test.
func TestQualSP270FreshReceiptUnresolvedOrigin(t *testing.T) {
	fixture := sp270Fixture(t)
	baseline, _ := fixture.report(t, fixture.rows)
	sp270RequireCompleteFixtureShape(t, baseline.Classes)
	sp270RequireObservedEmpty(t, baseline.AuthorityVersionParts.ProgrammeVersions)
	at := time.UnixMilli(1720000000123)
	for i := 0; i < len(fixture.rows); i += 3 {
		role := fixture.rows[i].Binding.Role
		for _, kind := range []string{"original inventory populated", "account root populated", "account journal pending"} {
			t.Run(role+"/"+kind, func(t *testing.T) {
				rows := append([]d16qualification.Observation(nil), fixture.rows...)
				binding := rows[i].Binding
				switch kind {
				case "original inventory populated":
					rows[i] = d16qualification.OriginalStore(binding, at, 1)
				case "account root populated":
					// An ordinary synthetic root distinct from the empty
					// encoding carries no actual native-state assertion.
					rows[i+1] = d16qualification.PreGenesis(binding, at.Add(time.Second), bytes.Repeat([]byte{0x12}, 32), 0)
				case "account journal pending":
					rows[i+1] = d16qualification.PreGenesis(binding, at.Add(time.Second), bytes.Clone(common.EmptyTrieHash), 1)
				}
				report, _ := fixture.report(t, rows)
				for _, count := range sp270ClassCounts(report.Classes) {
					sp270RequireUnknown(t, count)
				}
				sp270RequireUnknown(t, report.AuthorityVersionParts.ProgrammeVersions)
			})
		}
	}
}
