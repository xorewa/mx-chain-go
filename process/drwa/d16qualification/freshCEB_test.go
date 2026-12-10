package d16qualification

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/stretchr/testify/require"
)

// All bytes are ordinary detached owner-output representations. No source
// authenticity, original acquisition, real state or admission is fabricated.
func TestQualD16OrdinaryFreshCEBDisposition(t *testing.T) {
	roles := []struct {
		name  string
		shard uint32
	}{
		{"validator0", core.MetachainShardId}, {"observer3", core.MetachainShardId},
		{"validator1", 0}, {"observer0", 0}, {"observer1", 1}, {"observer2", 2},
	}
	var manifestRoles []map[string]string
	var observations []Observation
	at := time.UnixMilli(1720000000000)
	binding := fixtureBinding(t, roles[0].name)
	for _, role := range roles {
		manifestRoles = append(manifestRoles, map[string]string{"id": role.name})
		b := fixtureBinding(t, role.name)
		original := OriginalStore(b, at, 0)
		account := PreGenesis(b, at.Add(time.Second), common.EmptyTrieHash, 0)
		account.ClassScopes = []ClassScopeCount{
			ObservedScope("CEBs", "currentLocalDependencies", "native_local_CEB_bodies", "body_records",
				role.shard, "account_root", "complete_empty_native_accounts_trie", 0),
			ObservedScope("CEBs", "LocalDependencyGate", "native_local_current_CEB_pointers", "pointer_records",
				role.shard, "account_root", "complete_empty_native_accounts_trie", 0),
			FreshCEBRoleScope(role.shard),
			ObservedScope("restrictions", "EmergencyHeadOwner", "native_local_emergency_restriction_heads",
				"restriction_head_records", role.shard, "account_root", "complete_empty_native_accounts_trie", 0),
			FreshRestrictionRoleScope(role.shard),
			FreshACKRoleScope(role.shard),
		}
		if role.shard == core.MetachainShardId {
			account.Classes.Intents, account.Classes.ImmutableCreation = *valueCount(0), *valueCount(0)
			account.ClassScopes = append(account.ClassScopes,
				ObservedScope("restrictions", "emergencyReplication", "native_retained_emergency_restriction_history",
					"retained_version_records", role.shard, "account_root", "complete_empty_native_accounts_trie", 0),
				ObservedScope("ACKs", "convergenceRecords", "native_metachain_convergence_ACK_credits",
					"credited_entries", role.shard, "account_root", "complete_empty_native_accounts_trie", 0),
				ObservedScope("ACKs", "emergencyReplication", "native_retained_emergency_ACK_proof_entries",
					"credited_proof_entries", role.shard, "account_root", "complete_empty_native_accounts_trie", 0),
				ObservedScope("intents", "registrationRecords", "native_metachain_bootstrap_intents",
					"intent_records", role.shard, "account_root", "complete_empty_native_accounts_trie", 0),
				ObservedScope("intents", "registrationRecords", "native_metachain_retained_intent_associations",
					"association_records", role.shard, "account_root", "complete_empty_native_accounts_trie", 0),
				ObservedScope("immutable_creation_properties", "RegistryRegistration", "native_registered_regulated_token_property_subjects",
					"registered_token_subjects", role.shard, "account_root", "complete_empty_native_accounts_trie", 0),
				ObservedScope("immutable_creation_properties", "registrationRecords", "native_metachain_intent_creation_commitment_bodies",
					"intent_body_records", role.shard, "account_root", "complete_empty_native_accounts_trie", 0),
				ObservedScope("immutable_creation_properties", "registrationRecords", "native_metachain_registered_creation_associations",
					"association_records", role.shard, "account_root", "complete_empty_native_accounts_trie", 0))
			for _, family := range []string{core.FungibleESDT, core.NonFungibleESDTv2, core.SemiFungibleESDT,
				core.MetaESDT, core.DynamicNFTESDT, core.DynamicSFTESDT, core.DynamicMetaESDT} {
				account.ClassScopes = append(account.ClassScopes,
					ObservedScope("immutable_creation_properties", "esdt", "native_metachain_esdt_creation_definition_"+family,
						"token_definition_records", role.shard, "account_root", "complete_empty_native_accounts_trie", 0))
			}
		} else {
			// The execution owner observes a local type projection, not
			// an additional canonical creation record.
			account.ClassScopes = append(account.ClassScopes,
				ObservedScope("immutable_creation_properties", "GlobalMetadataHandler",
					"native_local_global_token_family_projection_"+core.FungibleESDT, "family_projection_records",
					role.shard, "account_root", "complete_empty_native_accounts_trie", 0))
		}
		// Detached reporting metadata, not a native ownership attestation.
		// The storage names come from this fixture, not the join.
		ids := []string{}
		for _, scope := range account.ClassScopes {
			if !slices.Contains(ids, scope.ClassID) {
				ids = append(ids, scope.ClassID)
			}
		}
		origins := []OriginalOriginDisposition{
			{UnitKind: "fixture-account-root", Owner: "fixture-root-owner", Applicability: "observed_owner",
				Disposition: "observed_empty_native_account_scope", ClassIDs: ids, ClassRelationship: "source_mapped_scopes"},
			{UnitKind: "fixture-original-storage", Owner: "fixture-storage-owner", Applicability: "configured_original_database",
				Disposition: "observed_empty_original_store_scope", ClassIDs: ids, ClassRelationship: "source_mapped_scopes"},
		}
		account.OriginalOwnership = &OriginalOwnershipDeclaration{
			ShardID: role.shard, OriginalStoreObservedEmpty: true, AccountRootObservedEmpty: true, NativeStorageRosterObserved: true,
			Origins: origins, Classes: OriginalOwnershipClasses(account.Classes, origins),
		}
		observations = append(observations, original, account)
	}
	native := strings.Repeat("a", 64)
	raw, err := json.Marshal(map[string]any{
		"schema":                  "f3-sealed-localnet-manifest-v1",
		"node":                    map[string]string{"commit": strings.Repeat("b", 40), "tree": strings.Repeat("c", 40)},
		"native_package_identity": map[string]string{"sha256": native},
		"frozen_operator":         map[string]string{"canonical_deploy_commit": strings.Repeat("d", 40)},
		"roles":                   manifestRoles,
		"members": map[string]manifestMember{
			"node/config/drwa-startup-record.json": {SHA256: binding.StartupRecordSHA256, Bytes: 3},
			"node/node":                            {SHA256: binding.ReleaseBinarySHA256, Bytes: 7},
			"node/config/config_validator.toml":    {SHA256: binding.MainConfigSHA256, Bytes: 5},
			"node/config/config_observer.toml":     {SHA256: binding.MainConfigSHA256, Bytes: 5},
		},
	})
	require.NoError(t, err)
	sum := sha256.Sum256(raw)
	manifest := hex.EncodeToString(sum[:])
	got, err := FreshCEBFromOwners(raw, manifest, native, observations)
	require.NoError(t, err)
	require.Equal(t, manifest, got.ManifestSHA256)
	require.Equal(t, native, got.NativePackageSHA256)
	require.Equal(t, uint64(6), got.RequiredRoles)
	require.Equal(t, uint64(2), got.CanonicalOwnerRoles)
	require.Equal(t, uint64(4), got.ReplicaOwnerRoles)
	require.Equal(t, "observed", got.DeclaredCanonicalVersions.Availability)
	require.Zero(t, *got.DeclaredCanonicalVersions.Count)
	require.False(t, *got.DeclaredCanonicalVersions.Present)

	// The operator may have received a later public report instead of
	// the requested original-account phase. It is not a substitute for
	// the required pre-genesis report even though its wire type is valid.
	otherPhase := CanonicalGenesis(binding, at.Add(2*time.Second), nil, nil)
	selection := append([]Observation(nil), observations...)
	selection[0] = otherPhase
	wrongPhase, err := FreshCEBFromOwners(raw, manifest, native, selection)
	require.Error(t, err)
	require.Empty(t, wrongPhase)
	// The operator has the individual synthetic observations but the
	// manifest has not yet arrived with the final role list.
	var unfinished map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(raw, &unfinished))
	delete(unfinished, "roles")
	partial, err := json.Marshal(unfinished)
	require.NoError(t, err)
	partialHash := sha256.Sum256(partial)
	unavailable, err := FreshCEBFromOwners(partial, hex.EncodeToString(partialHash[:]), native, observations)
	require.Error(t, err)
	require.Empty(t, unavailable)

	// Two exports of the same phase can arrive in an ordinary report
	// folder. They must not be counted twice or used instead of a
	// missing independently supplied phase.
	for _, index := range []int{0, 1} {
		repeated := append([]Observation(nil), observations...)
		repeated = append(repeated, observations[index])
		report, err := FreshCEBFromOwners(raw, manifest, native, repeated)
		require.Error(t, err)
		require.Empty(t, report)
	}

	// Ordinary evidence collection while one owner's phase has not yet
	// arrived leaves the class unknown, not a partial replica-count total.
	incomplete, err := FreshCEBFromOwners(raw, manifest, native, observations[:len(observations)-1])
	require.NoError(t, err)
	require.Equal(t, "unavailable", incomplete.DeclaredCanonicalVersions.Availability)
	require.Nil(t, incomplete.DeclaredCanonicalVersions.Count)
	require.Zero(t, incomplete.CanonicalOwnerRoles)
	// Existing local body/pointer scopes without the joined original role
	// source are not enough (for example a prior schema-compatible receipt).
	old := append([]Observation(nil), observations...)
	old[1].ClassScopes = old[1].ClassScopes[:2]
	incomplete, err = FreshCEBFromOwners(raw, manifest, native, old)
	require.NoError(t, err)
	require.Nil(t, incomplete.DeclaredCanonicalVersions.Count)

	t.Run("restriction canonical domains", func(t *testing.T) {
		disposition, err := FreshRestrictionsFromOwners(raw, manifest, native, observations)
		require.NoError(t, err)
		require.Equal(t, manifest, disposition.ManifestSHA256)
		require.Equal(t, native, disposition.NativePackageSHA256)
		require.Equal(t, uint64(6), disposition.RequiredRoles)
		require.Equal(t, uint64(4), disposition.CanonicalSourceShards)
		require.Equal(t, "observed", disposition.DeclaredCanonicalRestrictions.Availability)
		require.Zero(t, *disposition.DeclaredCanonicalRestrictions.Count)
		require.False(t, *disposition.DeclaredCanonicalRestrictions.Present)

		// All scopes are present except the last role's ordinary later
		// account receipt, which has not yet been supplied.
		missing, err := FreshRestrictionsFromOwners(raw, manifest, native, observations[:len(observations)-1])
		require.NoError(t, err)
		require.Nil(t, missing.DeclaredCanonicalRestrictions.Count)
		require.Equal(t, "unavailable", missing.DeclaredCanonicalRestrictions.Availability)
		require.Zero(t, missing.CanonicalSourceShards)

		// Prior native schema-compatible receipt contains only local
		// emergency observations, not the canonical holder/retention join.
		previous := append([]Observation(nil), observations...)
		previous[1].ClassScopes = nil
		for _, scope := range observations[1].ClassScopes {
			if scope.Scope != FreshRestrictionRoleScope(roles[0].shard).Scope {
				previous[1].ClassScopes = append(previous[1].ClassScopes, scope)
			}
		}
		missing, err = FreshRestrictionsFromOwners(raw, manifest, native, previous)
		require.NoError(t, err)
		require.Nil(t, missing.DeclaredCanonicalRestrictions.Count)
		ceb, err := FreshCEBFromOwners(raw, manifest, native, previous)
		require.NoError(t, err)
		require.Zero(t, *ceb.DeclaredCanonicalVersions.Count)

		// The ordinary retained metachain history scope is a distinct
		// required source, even when the current head and joined role
		// report are available. A partially collected receipt stays null.
		withoutHistory := append([]Observation(nil), observations...)
		withoutHistory[1].ClassScopes = nil
		for _, scope := range observations[1].ClassScopes {
			if scope.Scope != "native_retained_emergency_restriction_history" {
				withoutHistory[1].ClassScopes = append(withoutHistory[1].ClassScopes, scope)
			}
		}
		missing, err = FreshRestrictionsFromOwners(raw, manifest, native, withoutHistory)
		require.NoError(t, err)
		require.Nil(t, missing.DeclaredCanonicalRestrictions.Count)

		// A restriction owner does not depend on an unrelated CEB
		// scope being available; each class has its own complete join.
		independent := append([]Observation(nil), observations...)
		for i := range independent {
			independent[i].ClassScopes = nil
			for _, scope := range observations[i].ClassScopes {
				if scope.ClassID == "restrictions" {
					independent[i].ClassScopes = append(independent[i].ClassScopes, scope)
				}
			}
		}
		disposition, err = FreshRestrictionsFromOwners(raw, manifest, native, independent)
		require.NoError(t, err)
		require.Zero(t, *disposition.DeclaredCanonicalRestrictions.Count)
		ceb, err = FreshCEBFromOwners(raw, manifest, native, independent)
		require.NoError(t, err)
		require.Nil(t, ceb.DeclaredCanonicalVersions.Count)
	})

	t.Run("stable ten-class inventory", func(t *testing.T) {
		// Detached phase-qualified count evidence for the later retention
		// constructor, separate from the pre-genesis account declaration.
		observations := append([]Observation(nil), observations...)
		var installations []Observation
		for i, role := range roles {
			account := &observations[2*i+1]
			d := *account.OriginalOwnership
			d.Origins = append(append([]OriginalOriginDisposition(nil), d.Origins...), OriginalOriginDisposition{
				UnitKind: "DRWAFinalityEvidenceRetentionUnit", Owner: "nativeFinalityEvidenceRetention",
				Applicability: "unknown", Disposition: "unknown", ClassIDs: []string{"ACKs"}, ClassRelationship: "source_mapped_scopes",
			})
			d.Classes = OriginalOwnershipClasses(account.Classes, d.Origins)
			account.OriginalOwnership = &d
			installations = append(installations, RetentionInstallation(account.Binding, at.Add(2*time.Second),
				"DRWAFinalityEvidenceRetentionUnit", &RetainedACKEvidence{
					Snapshot: RetentionSnapshotDigest(sha256.Sum256([]byte("[]"))),
					Scope: ObservedScope("ACKs", "drwaFinalityEvidenceRetention", "native_retained_registration_ACK_references",
						"distinct_registration_references", role.shard, "retention_snapshot_sha256", "durable_native_retention_envelope", 0),
				}))
		}
		// The original fixture uses two observations per role; keep that
		// arrangement for the existing incomplete-scope tests.
		report := func(raw []byte, manifest, native string, obs []Observation) (FreshInventoryDisposition, error) {
			input := append([]Observation(nil), obs...)
			for _, installation := range installations {
				for _, o := range obs {
					if o.Phase == "pre_genesis_account" && o.Binding == installation.Binding {
						input = append(input, installation)
						break
					}
				}
			}
			return FreshInventoryFromOwners(raw, manifest, native, input)
		}

		all, err := report(raw, manifest, native, observations)
		require.NoError(t, err)
		require.Equal(t, FreshInventorySchema, all.Schema)
		require.Equal(t, manifest, all.ManifestSHA256)
		require.Equal(t, native, all.NativePackageSHA256)
		require.Equal(t, uint64(6), all.RequiredRoles)
		for _, count := range []Count{all.Classes.Intents, all.Classes.CEBs, all.Classes.ImmutableCreation, all.Classes.Restrictions, all.Classes.ACKs} {
			require.True(t, isObservedZero(&count))
		}
		for _, count := range []Count{all.Classes.AuthorityVersions, all.Classes.PendingWork, all.Classes.Replay,
			all.Classes.ParserReferences, all.Classes.ContinuationEntitlements} {
			require.Nil(t, count.Count)
			require.Nil(t, count.Present)
			require.Equal(t, "unavailable", count.Availability)
			require.NotEmpty(t, count.Reason)
		}
		require.False(t, all.AllClassesDeclared)

		// An execution projection contributes coverage, never a second
		// canonical count. Its class-mapped storage cannot be unobserved.
		projection := append([]Observation(nil), observations...)
		d := *projection[5].OriginalOwnership
		d.Origins = append([]OriginalOriginDisposition(nil), d.Origins...)
		d.Origins = append(d.Origins, OriginalOriginDisposition{UnitKind: "fixture-unavailable-projection",
			Owner: "fixture-projection-owner", Applicability: "unknown", Disposition: "unknown",
			ClassIDs: []string{"immutable_creation_properties"}, ClassRelationship: "source_mapped_scopes"})
		d.Classes = OriginalOwnershipClasses(projection[5].Classes, d.Origins)
		projection[5].OriginalOwnership = &d
		withUnknown, err := report(raw, manifest, native, projection)
		require.NoError(t, err)
		require.Equal(t, unavailableFresh("complete_fresh_creation_owner_join_unavailable"), withUnknown.Classes.ImmutableCreation)
		require.Equal(t, all.Classes.Intents, withUnknown.Classes.Intents)
		require.Equal(t, all.Classes.Restrictions, withUnknown.Classes.Restrictions)
		require.Equal(t, all.Classes.CEBs, withUnknown.Classes.CEBs)
		require.Equal(t, all.Classes.ACKs, withUnknown.Classes.ACKs)

		// A declared origin whose placement is unknown cannot validate
		// the separately observed ACK scopes, even with a valid later
		// retention installation. An additional unknown origin is distinct
		// from the retention origin already declared in this fixture.
		ack := append([]Observation(nil), observations...)
		ad := *ack[1].OriginalOwnership
		ad.Origins = append([]OriginalOriginDisposition(nil), ad.Origins...)
		ad.Origins = append(ad.Origins, OriginalOriginDisposition{UnitKind: "fixture-unavailable-ack-origin",
			Owner: "fixture-unproved-ack-owner", Applicability: "unknown", Disposition: "unknown",
			ClassIDs: []string{"ACKs"}, ClassRelationship: "source_mapped_scopes"})
		ad.Classes = OriginalOwnershipClasses(ack[1].Classes, ad.Origins)
		ack[1].OriginalOwnership = &ad
		withUnknown, err = report(raw, manifest, native, ack)
		require.NoError(t, err)
		require.Equal(t, unavailableFresh("complete_fresh_ack_origin_ownership_unavailable"), withUnknown.Classes.ACKs)
		require.Equal(t, all.Classes.ImmutableCreation, withUnknown.Classes.ImmutableCreation)
		t.Run("retention installation phase refusals", func(t *testing.T) {
			reject := func(t *testing.T, input []Observation, reason string) {
				t.Helper()
				got, err := FreshInventoryFromOwners(raw, manifest, native, input)
				require.NoError(t, err)
				require.Equal(t, unavailableFresh(reason), got.Classes.ACKs)
				require.Equal(t, all.Classes.CEBs, got.Classes.CEBs)
				require.Equal(t, all.Classes.Intents, got.Classes.Intents)
				require.False(t, got.AllClassesDeclared)
			}
			_, err := FreshCEBFromOwners(raw, manifest, native, append(append([]Observation(nil), observations...), installations...))
			require.Error(t, err)
			_, err = FreshRestrictionsFromOwners(raw, manifest, native, append(append([]Observation(nil), observations...), installations...))
			require.Error(t, err)
			const missing = "complete_fresh_ack_retention_installation_unavailable"
			const origin = "complete_fresh_ack_origin_ownership_unavailable"
			full := func(obs []Observation, later []Observation) []Observation {
				return append(append([]Observation(nil), obs...), later...)
			}
			reject(t, full(observations, installations[1:]), missing)
			for _, tc := range []struct {
				name   string
				change func(*Observation)
			}{
				{"missing declaration", func(o *Observation) { o.RetentionInstallation = nil }},
				{"wrong unit", func(o *Observation) { o.RetentionInstallation.UnitKind = "ReceiptsUnit" }},
				{"wrong factory", func(o *Observation) { o.RetentionInstallation.Owner = "nativeDataStorageFactory" }},
				{"wrong placement", func(o *Observation) { o.RetentionInstallation.Placement = "external" }},
				{"earlier timestamp", func(o *Observation) { o.ObservedUnixMS = observations[1].ObservedUnixMS - 1 }},
				{"missing digest", func(o *Observation) { o.RetentionSnapshotSHA256 = nil }},
				{"wrong digest encoding", func(o *Observation) { o.RetentionSnapshotSHA256.Encoding = "unavailable" }},
				{"missing digest value", func(o *Observation) { o.RetentionSnapshotSHA256.Hex = nil }},
				{"nonempty envelope", func(o *Observation) {
					o.RetentionSnapshotSHA256 = RetentionSnapshotDigest(sha256.Sum256([]byte("[1]")))
				}},
				{"missing scope", func(o *Observation) { o.ClassScopes = nil }},
				{"duplicate scope", func(o *Observation) { o.ClassScopes = append(o.ClassScopes, o.ClassScopes[0]) }},
				{"wrong shard", func(o *Observation) { o.ClassScopes[0].ShardID = 1 }},
				{"nonzero references", func(o *Observation) { o.ClassScopes[0].Count = *valueCount(1) }},
			} {
				t.Run(tc.name, func(t *testing.T) {
					later := append([]Observation(nil), installations...)
					// Mutate detached DTOs only, never the owning producer.
					raw, err := json.Marshal(later[0])
					require.NoError(t, err)
					var changed Observation
					require.NoError(t, json.Unmarshal(raw, &changed))
					tc.change(&changed)
					later[0] = changed
					reject(t, full(observations, later), missing)
				})
			}
			later := append([]Observation(nil), installations...)
			later[0].Phase = "post_startup"
			got, err := FreshInventoryFromOwners(raw, manifest, native, full(observations, later))
			require.Error(t, err)
			require.Empty(t, got)
			got, err = FreshInventoryFromOwners(raw, manifest, native, full(observations, append(append([]Observation(nil), installations...), installations[0])))
			require.Error(t, err)
			require.Empty(t, got)

			for _, tc := range []struct {
				name   string
				change func([]OriginalOriginDisposition) []OriginalOriginDisposition
			}{
				{"missing pre-genesis mapping", func(origins []OriginalOriginDisposition) []OriginalOriginDisposition { return origins[:len(origins)-1] }},
				{"pre-genesis wrong factory", func(origins []OriginalOriginDisposition) []OriginalOriginDisposition {
					origins[len(origins)-1].Owner = "nativeDataStorageFactory"
					return origins
				}},
				{"wrong applicability", func(origins []OriginalOriginDisposition) []OriginalOriginDisposition {
					origins[len(origins)-1].Applicability = "configured_original_database"
					return origins
				}},
				{"wrong disposition", func(origins []OriginalOriginDisposition) []OriginalOriginDisposition {
					origins[len(origins)-1].Disposition = "observed_empty_original_store_scope"
					return origins
				}},
				{"wrong class mapping", func(origins []OriginalOriginDisposition) []OriginalOriginDisposition {
					origins[len(origins)-1].ClassIDs = []string{"ACKs", "replay"}
					return origins
				}},
				{"pre-genesis falsely observed", func(origins []OriginalOriginDisposition) []OriginalOriginDisposition {
					origins[len(origins)-1].Applicability = "configured_original_database"
					origins[len(origins)-1].Disposition = "observed_empty_original_store_scope"
					return origins
				}},
				{"extra unknown ACK origin", func(origins []OriginalOriginDisposition) []OriginalOriginDisposition {
					return append(origins, OriginalOriginDisposition{
						UnitKind: "fixture_unknown_origin", Owner: "fixture_other_owner", Applicability: "unknown",
						Disposition: "unknown", ClassIDs: []string{"ACKs"}, ClassRelationship: "source_mapped_scopes",
					})
				}},
			} {
				t.Run(tc.name, func(t *testing.T) {
					obs := append([]Observation(nil), observations...)
					d := *obs[1].OriginalOwnership
					d.Origins = tc.change(append([]OriginalOriginDisposition(nil), d.Origins...))
					d.Classes = OriginalOwnershipClasses(obs[1].Classes, d.Origins)
					obs[1].OriginalOwnership = &d
					reject(t, full(obs, installations), origin)
				})
			}
		})

		// An ordinary prior receipt can have no joined ACK declaration,
		// while the other four complete owner classes remain available.
		older := append([]Observation(nil), observations...)
		older[1].ClassScopes = nil
		for _, scope := range observations[1].ClassScopes {
			if scope.Scope != FreshACKRoleScope(roles[0].shard).Scope {
				older[1].ClassScopes = append(older[1].ClassScopes, scope)
			}
		}
		got, err := report(raw, manifest, native, older)
		require.NoError(t, err)
		require.Nil(t, got.Classes.ACKs.Count)
		require.Equal(t, all.Classes.Intents, got.Classes.Intents)
		require.Equal(t, all.Classes.ImmutableCreation, got.Classes.ImmutableCreation)
		require.Equal(t, all.Classes.CEBs, got.Classes.CEBs)
		require.Equal(t, all.Classes.Restrictions, got.Classes.Restrictions)

		// The actual canonical class declaration is independently required:
		// complete root/scopes without the owning count do not replace it.
		prior := append([]Observation(nil), observations...)
		prior[1].Classes.Intents = unavailableFresh("no_entitled_complete_intent_count")
		got, err = report(raw, manifest, native, prior)
		require.NoError(t, err)
		require.Nil(t, got.Classes.Intents.Count)
		require.Equal(t, all.Classes.ImmutableCreation, got.Classes.ImmutableCreation)
		require.Equal(t, all.Classes.ACKs, got.Classes.ACKs)

		// The prior native receipt may not yet carry a complete creation
		// declaration even when its intent and all joined domains are ready.
		prior = append([]Observation(nil), observations...)
		prior[1].Classes.ImmutableCreation = unavailableFresh("no_entitled_complete_creation_count")
		got, err = report(raw, manifest, native, prior)
		require.NoError(t, err)
		require.Nil(t, got.Classes.ImmutableCreation.Count)
		require.Equal(t, all.Classes.Intents, got.Classes.Intents)
		require.Equal(t, all.Classes.CEBs, got.Classes.CEBs)
		require.Equal(t, all.Classes.Restrictions, got.Classes.Restrictions)
		require.Equal(t, all.Classes.ACKs, got.Classes.ACKs)

		// A retained association and an individual native family are distinct
		// parts of the complete creation source. Prior ordinary receipts can
		// predate either scope; other classes remain independently available.
		for _, absentScope := range []string{
			"native_metachain_registered_creation_associations",
			"native_metachain_esdt_creation_definition_" + core.DynamicMetaESDT,
		} {
			prior = append([]Observation(nil), observations...)
			prior[1].ClassScopes = nil
			for _, scope := range observations[1].ClassScopes {
				if scope.Scope != absentScope {
					prior[1].ClassScopes = append(prior[1].ClassScopes, scope)
				}
			}
			got, err = report(raw, manifest, native, prior)
			require.NoError(t, err)
			require.Nil(t, got.Classes.ImmutableCreation.Count)
			require.Equal(t, all.Classes.Intents, got.Classes.Intents)
			require.Equal(t, all.Classes.CEBs, got.Classes.CEBs)
			require.Equal(t, all.Classes.Restrictions, got.Classes.Restrictions)
			require.Equal(t, all.Classes.ACKs, got.Classes.ACKs)
			require.False(t, got.AllClassesDeclared)
		}

		// One ordinary original phase is still outstanding.
		got, err = report(raw, manifest, native, observations[:len(observations)-1])
		require.NoError(t, err)
		require.Nil(t, got.Classes.Intents.Count)
		require.Nil(t, got.Classes.ImmutableCreation.Count)
		require.Nil(t, got.Classes.CEBs.Count)
		require.Nil(t, got.Classes.Restrictions.Count)
		require.Nil(t, got.Classes.ACKs.Count)

		// The retained emergency ACK scope is distinct from the current
		// joined role and convergence credits; a missing retained scope
		// leaves only that class unavailable.
		prior = append([]Observation(nil), observations...)
		prior[1].ClassScopes = nil
		for _, scope := range observations[1].ClassScopes {
			if scope.Scope != "native_retained_emergency_ACK_proof_entries" {
				prior[1].ClassScopes = append(prior[1].ClassScopes, scope)
			}
		}
		got, err = report(raw, manifest, native, prior)
		require.NoError(t, err)
		require.Nil(t, got.Classes.ACKs.Count)
		require.Equal(t, all.Classes.Restrictions, got.Classes.Restrictions)

		// Exercise the ordinary count-disposition geometry on a detached
		// subset of the existing fixture's roles and their complete receipts.
		// There is no new role, authoritative manifest or state. The subset's
		// individual receipts are ready, but one source domain is absent.
		var subsetManifest map[string]json.RawMessage
		require.NoError(t, json.Unmarshal(raw, &subsetManifest))
		subsetRoles, err := json.Marshal(manifestRoles[:len(manifestRoles)-1])
		require.NoError(t, err)
		subsetManifest["roles"] = subsetRoles
		subsetRaw, err := json.Marshal(subsetManifest)
		require.NoError(t, err)
		subsetSum := sha256.Sum256(subsetRaw)
		subsetDigest := hex.EncodeToString(subsetSum[:])
		subset, err := report(subsetRaw, subsetDigest, native, observations[:len(observations)-2])
		require.NoError(t, err)
		require.Equal(t, uint64(len(roles)-1), subset.RequiredRoles)
		for _, count := range []Count{subset.Classes.Intents, subset.Classes.CEBs,
			subset.Classes.ImmutableCreation, subset.Classes.Restrictions, subset.Classes.ACKs} {
			require.Equal(t, "unavailable", count.Availability)
			require.Nil(t, count.Count)
		}
		require.False(t, subset.AllClassesDeclared)

		// The stable summary's completion condition is about all ten
		// declarations, not admission or origin. Exercise its DTO semantics
		// independently without inventing a native owner result.
		zero := *valueCount(0)
		require.True(t, allFreshClassesDeclared(Classes{Intents: zero, CEBs: zero, AuthorityVersions: zero,
			ImmutableCreation: zero, PendingWork: zero, Restrictions: zero, ACKs: zero, Replay: zero,
			ParserReferences: zero, ContinuationEntitlements: zero}))
	})

}
