//go:build drwa_d16_qualification

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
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

type ordinaryUnavailableReport struct{}

func (ordinaryUnavailableReport) Write([]byte) (int, error) {
	return 0, errors.New("report output unavailable")
}

func TestQualD16OrdinaryBoundTool(t *testing.T) {
	native, startup, main, binary := strings.Repeat("a", 64), strings.Repeat("b", 64),
		strings.Repeat("c", 64), strings.Repeat("d", 64)
	node, tree, deploy := strings.Repeat("e", 40), strings.Repeat("f", 40), strings.Repeat("1", 40)
	for _, role := range []string{"validator0", "observer1"} {
		t.Run(role, func(t *testing.T) {
			binding := d16qualification.Binding{
				Role: role, StartupRecordSHA256: startup, MainConfigSHA256: main, ReleaseBinarySHA256: binary,
			}
			// Public detached manifest fixture, including whitespace that is
			// retained in the digest rather than reserialized.
			mainMember := "node/config/config_validator.toml"
			if role == "observer1" {
				mainMember = "node/config/config_observer.toml"
			}
			member := func(digest string) map[string]any { return map[string]any{"sha256": digest, "bytes": 3} }
			manifest := map[string]any{
				"schema":                  "f3-sealed-localnet-manifest-v1",
				"node":                    map[string]any{"commit": node, "tree": tree},
				"native_package_identity": map[string]any{"sha256": native},
				"frozen_operator":         map[string]any{"canonical_deploy_commit": deploy},
				"members": map[string]any{
					"node/config/drwa-startup-record.json": member(startup),
					"node/node":                            member(binary), mainMember: member(main),
				},
				"roles": []map[string]string{{"id": role}},
			}
			rawManifest, err := json.MarshalIndent(manifest, "", "  ")
			require.NoError(t, err)
			rawManifest = append(rawManifest, '\n')
			manifestHash := sha256.Sum256(rawManifest)
			expectedManifest := hex.EncodeToString(manifestHash[:])
			at := time.UnixMilli(1720000000123)
			h, r := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)

			original := d16qualification.OriginalStore(binding, at, 0)
			pre := d16qualification.PreGenesis(binding, at.Add(time.Second), nil, 0)
			pre.ClassScopes = []d16qualification.ClassScopeCount{
				d16qualification.ObservedScope("CEBs", "nativeOwner", "fixture_scope", "body_records", 1, "account_root", "native_root", 0),
			}
			ownershipOrigins := []d16qualification.OriginalOriginDisposition{{
				UnitKind: "NativeAccountRoot", Owner: "nativeOriginalAccountOwner",
				Applicability: "observed_owner", Disposition: "unknown", ClassIDs: []string{"CEBs"}, ClassRelationship: "source_mapped_scopes",
			}}
			pre.OriginalOwnership = &d16qualification.OriginalOwnershipDeclaration{
				ShardID: 1, Origins: ownershipOrigins,
				Classes: d16qualification.OriginalOwnershipClasses(pre.Classes, ownershipOrigins),
			}
			pre.EffectiveActivation = &d16qualification.EffectiveActivationEvidence{
				EnforcementEpoch: 12, SupernovaEpoch: 12, SupernovaRound: math.MaxUint64,
				RelayFlags: []d16qualification.EffectiveEpochFlag{{Name: "fixture_flag", ActivationEpoch: 12, EnabledAtEnforcement: true, ConfigField: "fixture_field"}},
			}
			canonical := d16qualification.CanonicalGenesis(binding, at.Add(2*time.Second), h, r)
			canonical.MinimumGenesis = &d16qualification.MinimumGenesisEvidence{
				ProfileSHA256: native, ReleaseSHA256: binary, MaxEverTokens: math.MaxUint64, PublicOperandsMatch: true,
				BudgetLimits: &d16qualification.MinimumBudgetEvidence{Records: 2, RetainedBytes: 3, NewRecordsPerEpoch: 1, MatchesSelection: true},
			}
			post := d16qualification.PostStartup(binding, at.Add(3*time.Second),
				d16qualification.ChainTuple{}, d16qualification.ChainTuple{Nonce: math.MaxUint64, Hash: h, Root: r})
			post.RetentionSnapshotSHA256 = d16qualification.RetentionSnapshotDigest([32]byte{4})

			for _, observation := range []d16qualification.Observation{original, pre, canonical, post} {
				t.Run(observation.Phase, func(t *testing.T) {
					raw, err := json.MarshalIndent(observation, "", "  ")
					require.NoError(t, err)
					// Also exercise independent JSON object ordering without
					// converting large uint64 values through floating point.
					var reordered map[string]any
					decoder := json.NewDecoder(bytes.NewReader(raw))
					decoder.UseNumber()
					require.NoError(t, decoder.Decode(&reordered))
					raw, err = json.Marshal(reordered)
					require.NoError(t, err)
					request, err := json.Marshal(bindingRequest{
						ManifestBytes: rawManifest, ObservationBytes: raw,
						ExpectedManifest: expectedManifest, ExpectedNative: native,
					})
					require.NoError(t, err)
					var out bytes.Buffer
					require.NoError(t, bind(bytes.NewReader(request), &out))
					want := d16qualification.BoundObservation{
						ManifestSHA256: expectedManifest, NativePackageSHA256: native,
						NodeCommit: node, NodeTree: tree, DeployCommit: deploy, Observation: observation,
					}
					expected, err := json.Marshal(want)
					require.NoError(t, err)
					require.Equal(t, append(expected, '\n'), out.Bytes())

					require.ErrorIs(t, bind(bytes.NewReader(request), ordinaryUnavailableReport{}), errBinding)
					var got d16qualification.BoundObservation
					require.NoError(t, json.Unmarshal(out.Bytes(), &got))
					require.Equal(t, want, got)
					require.Nil(t, got.Observation.Classes.Intents.Count)
					require.Equal(t, "unavailable", got.Observation.Classes.Intents.Availability)
				})
			}
		})
	}
}

// ordinaryFreshReportSupplier is the existing SP2-10 detached, count-only
// request fixture. It is a test-scoped supplier of report shape, not a
// SP2-70 fresh-path observation or an admitted localnet result.
func ordinaryFreshReportSupplier(t *testing.T) (bindingRequest, []d16qualification.Observation) {
	t.Helper()
	native, startup, main, binary := strings.Repeat("a", 64), strings.Repeat("b", 64),
		strings.Repeat("c", 64), strings.Repeat("d", 64)
	member := func(digest string) map[string]any { return map[string]any{"sha256": digest, "bytes": 3} }
	shards := []uint32{core.MetachainShardId, 0, 1, 2}
	roles := []string{"observer3", "observer0", "observer1", "observer2"}
	var manifestRoles []map[string]string
	var rows [][]byte
	var observations []d16qualification.Observation
	at := time.UnixMilli(1720000000000)
	for i, role := range roles {
		manifestRoles = append(manifestRoles, map[string]string{"id": role})
		binding := d16qualification.Binding{
			Role: role, StartupRecordSHA256: startup, MainConfigSHA256: main, ReleaseBinarySHA256: binary,
		}
		original := d16qualification.OriginalStore(binding, at, 0)
		account := d16qualification.PreGenesis(binding, at.Add(time.Second), common.EmptyTrieHash, 0)
		// Actual native inventory helper, used only on existing detached root
		// and same-runner acquisition representations, no state owner access.
		scopes, intents, creation := drwa.D16OriginalAccountInventory(shards[i], common.EmptyTrieHash, true)
		account.ClassScopes = scopes
		if intents != nil {
			account.Classes.Intents = *intents
		}
		if creation != nil {
			account.Classes.ImmutableCreation = *creation
		}
		// Detached reporting metadata, not a native ownership attestation.
		// The storage names come from this fixture, not the join.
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
			{UnitKind: "DRWAFinalityEvidenceRetentionUnit", Owner: "nativeFinalityEvidenceRetention", Applicability: "unknown",
				Disposition: "unknown", ClassIDs: []string{"ACKs"}, ClassRelationship: "source_mapped_scopes"},
		}
		account.OriginalOwnership = &d16qualification.OriginalOwnershipDeclaration{
			ShardID: shards[i], OriginalStoreObservedEmpty: true, AccountRootObservedEmpty: true, NativeStorageRosterObserved: true,
			Origins: origins, Classes: d16qualification.OriginalOwnershipClasses(account.Classes, origins),
		}
		for _, o := range []d16qualification.Observation{original, account} {
			observations = append(observations, o)
			raw, err := json.Marshal(o)
			require.NoError(t, err)
			rows = append(rows, raw)
		}
	}
	rawManifest, err := json.Marshal(map[string]any{
		"schema":                  "f3-sealed-localnet-manifest-v1",
		"node":                    map[string]string{"commit": strings.Repeat("e", 40), "tree": strings.Repeat("f", 40)},
		"native_package_identity": map[string]string{"sha256": native},
		"frozen_operator":         map[string]string{"canonical_deploy_commit": strings.Repeat("1", 40)},
		"roles":                   manifestRoles,
		"members": map[string]any{
			"node/config/drwa-startup-record.json": member(startup),
			"node/config/config_observer.toml":     member(main),
			"node/node":                            member(binary),
		},
	})
	require.NoError(t, err)
	sum := sha256.Sum256(rawManifest)
	request := bindingRequest{
		Operation: "fresh_ceb_disposition", Observations: rows,
		ManifestBytes: rawManifest, ExpectedManifest: hex.EncodeToString(sum[:]), ExpectedNative: native,
	}
	return request, observations
}

func TestQualD16OrdinaryFreshCEBTool(t *testing.T) {
	request, observations := ordinaryFreshReportSupplier(t)
	in, err := json.Marshal(request)
	require.NoError(t, err)
	var out bytes.Buffer
	require.NoError(t, bind(bytes.NewReader(in), &out))
	require.ErrorIs(t, bind(bytes.NewReader(in), ordinaryUnavailableReport{}), errBinding)
	var got d16qualification.FreshCEBDisposition
	require.NoError(t, json.Unmarshal(out.Bytes(), &got))
	require.Equal(t, request.ExpectedManifest, got.ManifestSHA256)
	require.Equal(t, uint64(4), got.RequiredRoles)
	require.Equal(t, uint64(1), got.CanonicalOwnerRoles)
	require.Equal(t, uint64(3), got.ReplicaOwnerRoles)
	require.Zero(t, *got.DeclaredCanonicalVersions.Count)

	request.Operation = "fresh_restriction_disposition"
	in, err = json.Marshal(request)
	require.NoError(t, err)
	out.Reset()
	require.NoError(t, bind(bytes.NewReader(in), &out))
	var restrictions d16qualification.FreshRestrictionDisposition
	require.NoError(t, json.Unmarshal(out.Bytes(), &restrictions))
	require.Equal(t, request.ExpectedManifest, restrictions.ManifestSHA256)
	require.Equal(t, uint64(4), restrictions.RequiredRoles)
	require.Equal(t, uint64(4), restrictions.CanonicalSourceShards)
	require.Zero(t, *restrictions.DeclaredCanonicalRestrictions.Count)

	request.Operation = "fresh_inventory_disposition"
	in, err = json.Marshal(request)
	require.NoError(t, err)
	out.Reset()
	require.NoError(t, bind(bytes.NewReader(in), &out))
	var missing d16qualification.FreshInventoryDisposition
	require.NoError(t, json.Unmarshal(out.Bytes(), &missing))
	require.Equal(t, "unavailable", missing.Classes.ACKs.Availability)
	require.Nil(t, missing.Classes.ACKs.Count)
	require.Nil(t, missing.Classes.ACKs.Present)
	require.Equal(t, "complete_fresh_ack_retention_installation_unavailable", missing.Classes.ACKs.Reason)
	require.False(t, missing.AllClassesDeclared)

	// Only the inventory operation receives the later detached installation
	// evidence. The existing two-phase CEB/restriction requests are unchanged.
	for _, account := range observations {
		if account.Phase != "pre_genesis_account" {
			continue
		}
		installation := d16qualification.RetentionInstallation(account.Binding, time.UnixMilli(account.ObservedUnixMS).Add(time.Second),
			"DRWAFinalityEvidenceRetentionUnit", &d16qualification.RetainedACKEvidence{
				Snapshot: d16qualification.RetentionSnapshotDigest(sha256.Sum256([]byte("[]"))),
				Scope: d16qualification.ObservedScope("ACKs", "drwaFinalityEvidenceRetention", "native_retained_registration_ACK_references",
					"distinct_registration_references", account.OriginalOwnership.ShardID,
					"retention_snapshot_sha256", "durable_native_retention_envelope", 0),
			})
		raw, e := json.Marshal(installation)
		require.NoError(t, e)
		request.Observations = append(request.Observations, raw)
	}
	in, err = json.Marshal(request)
	require.NoError(t, err)
	out.Reset()
	require.NoError(t, bind(bytes.NewReader(in), &out))
	var inventory d16qualification.FreshInventoryDisposition
	require.NoError(t, json.Unmarshal(out.Bytes(), &inventory))
	require.Equal(t, d16qualification.FreshInventorySchema, inventory.Schema)
	require.Equal(t, request.ExpectedManifest, inventory.ManifestSHA256)
	require.Equal(t, request.ExpectedNative, inventory.NativePackageSHA256)
	require.Equal(t, uint64(4), inventory.RequiredRoles)
	require.False(t, inventory.AllClassesDeclared)
	for _, count := range []d16qualification.Count{inventory.Classes.Intents, inventory.Classes.CEBs,
		inventory.Classes.ImmutableCreation, inventory.Classes.Restrictions, inventory.Classes.ACKs,
		inventory.Classes.PendingWork, inventory.Classes.Replay, inventory.Classes.ParserReferences, inventory.Classes.ContinuationEntitlements} {
		require.Equal(t, "observed", count.Availability)
		require.NotNil(t, count.Count)
		require.Zero(t, *count.Count)
	}
	count := inventory.Classes.AuthorityVersions
	require.Equal(t, "unavailable", count.Availability)
	require.Nil(t, count.Count)
	require.Nil(t, count.Present)
	require.Equal(t, "canonical_technical_root_effectivity_writer_not_installed", count.Reason)
	require.Equal(t, count, inventory.AuthorityVersionParts.TechnicalRootEffectivity)
	require.Equal(t, "writer code present", inventory.AuthorityVersionParts.TechnicalRootWriterCode.Result)
	require.Equal(t, "SP2-56", inventory.AuthorityVersionParts.TechnicalRootWriterCode.DueRow)
	require.Len(t, inventory.AuthorityVersionParts.TechnicalRootWriterCode.OutputSHA256, 64)
	require.Equal(t, "writer not installed; not reachable from a production path",
		inventory.AuthorityVersionParts.TechnicalRootWriterInstallation.Result)
	require.Equal(t, "SP2-56", inventory.AuthorityVersionParts.TechnicalRootWriterInstallation.DueRow)
	require.Len(t, inventory.AuthorityVersionParts.TechnicalRootWriterInstallation.OutputSHA256, 64)
	var shape struct {
		Classes map[string]d16qualification.Count `json:"classes"`
	}
	require.NoError(t, json.Unmarshal(out.Bytes(), &shape))
	require.Len(t, shape.Classes, 10)
}
