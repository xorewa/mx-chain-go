package d16qualification

import (
	"fmt"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/stretchr/testify/require"
)

type dep2ExpectedScope struct {
	owner, scope, unit string
}

// Independent expected owner-scope roster for the public report only. These
// observations are labelled test suppliers and are not native qualification.
func TestDep2Round29EmptyOwnerReportDoesNotInferCompleteness(t *testing.T) {
	meta := uint32(core.MetachainShardId)
	cases := []struct {
		class       string
		actual      func(uint32) []ClassScopeCount
		meta, shard []dep2ExpectedScope
	}{
		{
			"authority_versions_and_threshold_effectivity", programmeAuthorityScopes,
			[]dep2ExpectedScope{
				{"ProgrammeAuthorityInstallation", "native_installed_programme_authority_sets", "installed_set_records"},
				{"scopedAdmissionRecords", "native_retained_authority_purpose_versions", "authority_version_records"},
				{"PrepareInitialProgrammeGenesis", "native_retained_initial_programme_authority_bodies", "appointment_authority_body_records"},
			},
			nil,
		},
		{
			"pending_work", pendingWorkScopes,
			[]dep2ExpectedScope{
				{"pendingFinalRecords", "native_pending_final_heads", "head_records"},
				{"governedActionRecords", "native_metachain_pending_governed_action_records", "pending_action_records"},
				{"registrationRecords", "native_bootstrap_deny_activation_records", "bootstrap_deny_records"},
			},
			[]dep2ExpectedScope{
				{"pendingFinalRecords", "native_pending_final_heads", "head_records"},
				{"registrySettlement", "native_local_pending_registry_ordinals", "pending_ordinal_records"},
				{"sourceReceiptRecords", "native_pending_source_receipts", "pending_receipt_records"},
				{"sourceGrantRecords", "native_open_source_grants", "open_grant_records"},
			},
		},
		{
			"replay", replayScopes,
			[]dep2ExpectedScope{
				{"governedActionRecords", "native_metachain_governed_action_nonce_counters", "counter_records"},
				{"ConvergenceHost", "native_retained_convergence_creation_receipts", "creation_receipt_records"},
				{"requalificationRecords", "native_metachain_requalification_epoch_high_water", "high_water_records"},
				{"requalificationRecords", "native_metachain_retained_requalification_epoch_reservations", "reservation_records"},
			},
			[]dep2ExpectedScope{
				{"registrySettlement", "native_local_registry_non_reuse_anchors", "non_reuse_anchor_records"},
				{"sourceGrantRecords", "native_retained_consumed_or_closed_source_grant_facts", "terminal_grant_records"},
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.class, func(t *testing.T) {
			newReport := func() (packageManifest, map[string]freshOwnerRolePair) {
				t.Helper()
				var manifest packageManifest
				pairs := make(map[string]freshOwnerRolePair)
				for i, shard := range []uint32{0, 1, 2, meta} {
					id := fmt.Sprintf("observer%d", i)
					manifest.Roles = append(manifest.Roles, struct {
						ID string `json:"id"`
					}{id})
					b := fixtureBinding(t, id)
					now := time.UnixMilli(100)
					original := OriginalStore(b, now, 0)
					account := PreGenesis(b, now.Add(time.Millisecond), common.EmptyTrieHash, 0)
					// An independent local scope identifies each owner, including
					// execution roles with no programme-authority projection.
					account.ClassScopes = []ClassScopeCount{ObservedScope("CEBs", "fixture-report", "fixture-shard", "fixture-count", shard, "account_root", "fixture-only", 0)}
					wanted := tc.shard
					if shard == meta {
						wanted = tc.meta
					}
					var scopes []ClassScopeCount
					for _, s := range wanted {
						scopes = append(scopes, ClassScopeCount{
							ClassID: tc.class, Owner: s.owner, Scope: s.scope, CountUnit: s.unit,
							ShardID: shard, RootField: "account_root", Basis: "complete_empty_native_accounts_trie",
							Complete: true, Count: *valueCount(0),
						})
					}
					require.Equal(t, scopes, tc.actual(shard), "exact public scope names, units and shard ownership")
					account.ClassScopes = append(account.ClassScopes, scopes...)
					var origins []OriginalOriginDisposition
					if len(scopes) != 0 {
						origins = []OriginalOriginDisposition{
							{UnitKind: "fixture-root", Owner: "fixture-account-owner", Applicability: "observed_owner",
								Disposition: "observed_empty_native_account_scope", ClassIDs: []string{tc.class}, ClassRelationship: "source_mapped_scopes"},
							{UnitKind: "fixture-store", Owner: "fixture-storage-owner", Applicability: "configured_original_database",
								Disposition: "observed_empty_original_store_scope", ClassIDs: []string{tc.class}, ClassRelationship: "source_mapped_scopes"},
						}
						if tc.class == "pending_work" || tc.class == "replay" {
							origins = append(origins, OriginalOriginDisposition{
								UnitKind: "DRWAReplayHistory", Owner: "nativeDRWAReplayHistory", Applicability: "observed_owner",
								Disposition: "observed_empty_replay_archive_scope", ClassIDs: []string{tc.class}, ClassRelationship: "source_mapped_scopes",
							})
						}
					}
					account.OriginalOwnership = &OriginalOwnershipDeclaration{
						ShardID: shard, OriginalStoreObservedEmpty: true, AccountRootObservedEmpty: true,
						NativeStorageRosterObserved: true, Origins: origins, Classes: OriginalOwnershipClasses(account.Classes, origins),
					}
					pairs[id] = freshOwnerRolePair{original: &original, account: &account}
				}
				return manifest, pairs
			}
			m, p := newReport()
			actual := freshEmptyOwnerClass(m, p, tc.class, tc.actual)
			require.Equal(t, *valueCount(0), actual)
			// Omission, duplication or a mismatched scope leaves the total
			// unknown even when all other zero observations are available.
			for _, tcMut := range []struct {
				name   string
				change func(*packageManifest, map[string]freshOwnerRolePair)
			}{
				{"missing role", func(_ *packageManifest, p map[string]freshOwnerRolePair) { delete(p, "observer0") }},
				{"missing shard domain", func(m *packageManifest, _ map[string]freshOwnerRolePair) { m.Roles = m.Roles[1:] }},
				{"missing scope", func(_ *packageManifest, p map[string]freshOwnerRolePair) {
					a := p["observer3"].account
					a.ClassScopes = a.ClassScopes[:len(a.ClassScopes)-1]
				}},
				{"duplicate scope", func(_ *packageManifest, p map[string]freshOwnerRolePair) {
					a := p["observer3"].account
					a.ClassScopes = append(a.ClassScopes, a.ClassScopes[1])
				}},
				{"wrong owner", func(_ *packageManifest, p map[string]freshOwnerRolePair) {
					p["observer3"].account.ClassScopes[1].Owner = "unrelated-report"
				}},
				{"unavailable count", func(_ *packageManifest, p map[string]freshOwnerRolePair) {
					p["observer3"].account.ClassScopes[1].Count = Count{Availability: "unavailable"}
				}},
				{"missing origin roster", func(_ *packageManifest, p map[string]freshOwnerRolePair) {
					p["observer3"].account.OriginalOwnership.NativeStorageRosterObserved = false
				}},
			} {
				t.Run(tcMut.name, func(t *testing.T) {
					m, p := newReport()
					tcMut.change(&m, p)
					actual := freshEmptyOwnerClass(m, p, tc.class, tc.actual)
					require.Equal(t, "unavailable", actual.Availability)
					require.Nil(t, actual.Count)
					require.Nil(t, actual.Present)
					require.Equal(t, "complete_fresh_"+tc.class+"_owner_join_unavailable", actual.Reason)
				})
			}
		})
	}
}

func TestDep2Round29AccountScopeIsNotAnOriginalStorageProjection(t *testing.T) {
	o := &Observation{ClassScopes: []ClassScopeCount{
		{ClassID: "pending_work", RootField: "original_storage"},
		{ClassID: "replay", RootField: "account_root"},
	}}
	require.False(t, hasAccountClassScope(o, "pending_work"))
	require.False(t, hasAccountClassScope(o, "unobserved"))
	require.True(t, hasAccountClassScope(o, "replay"))
}

// The declaration join is a public report reader, not owner authentication.
// Verify a one-to-one association in both directions; missing and repeated
// origins never promote the report to a complete empty class.
func TestDep2Round29OriginalScopeMappingMustBeExact(t *testing.T) {
	const class = "pending_work"
	makeReport := func() *Observation {
		o := &Observation{OriginalOwnership: &OriginalOwnershipDeclaration{
			ShardID: 1, OriginalStoreObservedEmpty: true, AccountRootObservedEmpty: true,
			NativeStorageRosterObserved: true,
			Origins: []OriginalOriginDisposition{
				{UnitKind: "fixture-account", Owner: "fixture-owner", ClassIDs: []string{class},
					Applicability: "observed_owner", Disposition: "observed_empty_native_account_scope",
					ClassRelationship: "source_mapped_scopes"},
				{UnitKind: "fixture-storage", Owner: "fixture-store-owner", ClassIDs: []string{class},
					Applicability: "configured_original_database", Disposition: "observed_empty_original_store_scope",
					ClassRelationship: "source_mapped_scopes"},
			},
			Classes: []OriginalClassOwnership{{ClassID: class, SourceKinds: []string{"fixture-account", "fixture-storage"}}},
		}}
		return o
	}
	good := makeReport()
	require.True(t, freshDeclaredClass(freshOwnerRolePair{account: good}, 1, class, true))
	for _, tc := range []struct {
		name string
		edit func(*OriginalOwnershipDeclaration)
	}{
		{"duplicate source kind", func(d *OriginalOwnershipDeclaration) {
			d.Classes[0].SourceKinds = append(d.Classes[0].SourceKinds, "fixture-account")
		}},
		{"missing source kind", func(d *OriginalOwnershipDeclaration) { d.Classes[0].SourceKinds = d.Classes[0].SourceKinds[:1] }},
		{"duplicate class row", func(d *OriginalOwnershipDeclaration) { d.Classes = append(d.Classes, d.Classes[0]) }},
		{"empty owner", func(d *OriginalOwnershipDeclaration) { d.Origins[0].Owner = "" }},
		{"unmapped origin", func(d *OriginalOwnershipDeclaration) { d.Origins[0].ClassIDs = nil }},
		{"unknown origin placement", func(d *OriginalOwnershipDeclaration) { d.Origins[1].Disposition = "unknown" }},
		{"multiple account roots", func(d *OriginalOwnershipDeclaration) {
			d.Origins[1].Applicability = "observed_owner"
			d.Origins[1].Disposition = "observed_empty_native_account_scope"
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o := makeReport()
			tc.edit(o.OriginalOwnership)
			require.False(t, freshDeclaredClass(freshOwnerRolePair{account: o}, 1, class, true))
		})
	}
}
