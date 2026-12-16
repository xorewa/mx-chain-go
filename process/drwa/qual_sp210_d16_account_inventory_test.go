package drwa

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/process/drwa/d16qualification"
	"github.com/multiversx/mx-chain-go/state"
	stateMock "github.com/multiversx/mx-chain-go/testscommon/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/stretchr/testify/require"
)

// Ordinary detached positive fixture of the exact complete native root
// encoding. The fixture is not an original-store or admission receipt.
func TestQualD16OrdinaryNativeAccountInventory(t *testing.T) {
	shard, shardIntents, shardCreation := D16OriginalAccountInventory(1, common.EmptyTrieHash, true)
	meta, metaIntents, metaCreation := D16OriginalAccountInventory(core.MetachainShardId, common.EmptyTrieHash, true)
	noAcquisition, unavailable, unavailableCreation := D16OriginalAccountInventory(core.MetachainShardId, common.EmptyTrieHash, false)
	require.Nil(t, shardIntents)
	require.Nil(t, unavailable)
	require.Nil(t, shardCreation)
	require.Nil(t, unavailableCreation)
	require.Equal(t, meta[:len(meta)-3], noAcquisition)
	// A normal populated-root coordinate has no complete inventory from this
	// narrow owner; it is not treated as an empty scope.
	populated, noTotal, noCreationTotal := D16OriginalAccountInventory(core.MetachainShardId, bytes.Repeat([]byte{2}, 32), true)
	require.Nil(t, populated)
	require.Nil(t, noTotal)
	require.Nil(t, noCreationTotal)
	require.NotNil(t, metaIntents)
	require.Equal(t, "observed", metaIntents.Availability)
	require.Zero(t, *metaIntents.Count)
	require.False(t, *metaIntents.Present)
	require.NotNil(t, metaCreation)
	require.Equal(t, "observed", metaCreation.Availability)
	require.Zero(t, *metaCreation.Count)
	require.False(t, *metaCreation.Present)
	require.Len(t, shard, 27)
	require.Len(t, meta, 41)
	require.Equal(t, d16qualification.FreshCEBRoleScope(1), shard[len(shard)-3])
	require.Equal(t, d16qualification.FreshCEBRoleScope(core.MetachainShardId), meta[len(meta)-3])
	require.Equal(t, d16qualification.FreshRestrictionRoleScope(1), shard[len(shard)-2])
	require.Equal(t, d16qualification.FreshRestrictionRoleScope(core.MetachainShardId), meta[len(meta)-2])
	require.Equal(t, d16qualification.FreshACKRoleScope(1), shard[len(shard)-1])
	require.Equal(t, d16qualification.FreshACKRoleScope(core.MetachainShardId), meta[len(meta)-1])
	want := []string{"native_local_CEB_bodies", "native_pending_final_heads",
		"native_local_emergency_restriction_heads", "native_retained_CEB_parser_references", "native_local_current_CEB_pointers",
		"native_local_pending_programme_recovery_heads", "native_local_terminal_programme_recovery_heads",
		"native_local_retained_programme_recovery_predecessor_history", "native_local_unresumed_requalification_action_heads",
		"native_local_resumed_requalification_outcome_heads", "native_retained_resumed_requalification_entitlement_history",
		"native_metachain_bootstrap_intents", "native_metachain_retained_intent_associations", "native_installed_programme_authority_sets",
		"native_metachain_convergence_ACK_credits", "native_metachain_governed_action_nonce_counters",
		"native_retained_authority_purpose_versions", "native_registered_regulated_token_property_subjects",
		"native_retained_emergency_restriction_history", "native_consumed_continuation_entitlements",
		"native_retained_convergence_creation_receipts", "native_metachain_pending_governed_action_records",
		"native_metachain_terminal_requalification_and_recovery_actions", "native_metachain_retained_convergence_parent_receipts",
		"native_metachain_requalification_epoch_high_water", "native_metachain_retained_requalification_epoch_reservations",
		"native_retained_initial_programme_authority_bodies", "native_bootstrap_deny_activation_records", "native_retained_emergency_ACK_proof_entries",
		"native_metachain_intent_creation_commitment_bodies", "native_metachain_registered_creation_associations"}
	families := []string{core.FungibleESDT, core.NonFungibleESDTv2, core.SemiFungibleESDT, core.MetaESDT, core.DynamicNFTESDT, core.DynamicSFTESDT, core.DynamicMetaESDT}
	for _, family := range families {
		want = append(want, "native_metachain_esdt_creation_definition_"+family)
	}
	for i, scope := range want {
		require.Equal(t, scope, meta[i].Scope)
	}
	wantShard := append(append([]string{}, want[:11]...), "native_local_pending_registry_ordinals", "native_local_registry_non_reuse_anchors", "native_pending_source_receipts", "native_open_source_grants", "native_retained_consumed_or_closed_source_grant_facts", "native_local_bootstrap_creation_binding_receipts")
	for _, family := range families {
		wantShard = append(wantShard, "native_local_global_token_family_projection_"+family)
	}
	for i, scope := range shard[:len(wantShard)] {
		require.Equal(t, wantShard[i], scope.Scope)
		require.Equal(t, uint32(1), scope.ShardID)
		if i >= 17 {
			require.Equal(t, "immutable_creation_properties", scope.ClassID)
			require.Equal(t, "GlobalMetadataHandler", scope.Owner)
			require.Equal(t, "family_projection_records", scope.CountUnit)
			require.True(t, scope.Complete)
			require.Zero(t, *scope.Count.Count)
		}
	}
	for _, scope := range meta[len(want)-len(families) : len(want)] {
		require.Equal(t, "immutable_creation_properties", scope.ClassID)
		require.Equal(t, "esdt", scope.Owner)
		require.Equal(t, "token_definition_records", scope.CountUnit)
	}
	classes := make(map[string]bool)
	for _, row := range meta {
		classes[row.ClassID] = true
	}
	require.Len(t, classes, 10)
	for _, row := range meta {
		require.True(t, row.Complete)
		require.NotEmpty(t, row.Owner)
		require.NotEmpty(t, row.CountUnit)
		require.Equal(t, "observed", row.Count.Availability)
		require.Zero(t, *row.Count.Count)
		require.False(t, *row.Count.Present)
	}
}

// Existing typed native readback on an inert detached account fixture. This
// neither creates a genesis nor opens a store or calls native execution.
func TestQualD16OrdinaryCanonicalMinimumOwner(t *testing.T) {
	selected := config.DRWAMinimumGenesis{
		ProfileDigest: [32]byte{1}, ReleaseDigest: [32]byte{2},
		MaxEverTokens: 64, RegistryProofBytes: 1024,
		ActionClasses: []config.DRWAActionClass{{Name: "FIXTURE_NETWORK", SubjectKind: 4}},
	}
	limits := config.DRWAInitialProgrammeLimits{RecordBytes: 4096, Records: 128, RetainedBytes: 4096, NewRecordsPerEpoch: 32}
	root := bytes.Repeat([]byte{3}, 32)
	adapter := &stateMock.AccountsStub{RootHashCalled: func() ([]byte, error) { return root, nil }}
	m, h := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	codec, err := newRegistrationRecords(adapter, m, h, 4096)
	require.NoError(t, err)
	classes, err := encodeActionClasses(codec, selected.ActionClasses)
	require.NoError(t, err)
	plane := append([]byte("NORMAL"), make([]byte, 8)...)
	plane = append(plane, selected.ReleaseDigest[:]...)
	values := map[string][]byte{
		genesisPlaneKey: plane, minimumProfileKey: selected.ProfileDigest[:],
		maxEverTokensKey:        binary.BigEndian.AppendUint64(nil, selected.MaxEverTokens),
		registryProofBytesKey:   binary.BigEndian.AppendUint64(nil, selected.RegistryProofBytes),
		actionClassesKey:        classes,
		reservedManagerKey:      ReservedManagerAddress(),
		localMembershipCountKey: make([]byte, 8),
		budgetLimitsKey:         budgetLimitsRecord(RegistrationResourceLimits{Records: limits.Records, RetainedBytes: limits.RetainedBytes, NewRecordsPerEpoch: limits.NewRecordsPerEpoch}),
	}
	user := &stateMock.UserAccountStub{Address: core.SystemAccountAddress, RetrieveValueCalled: func(key []byte) ([]byte, uint32, error) {
		return values[string(key)], 0, nil
	}}
	adapter.GetExistingAccountCalled = func(address []byte) (vmcommon.AccountHandler, error) {
		require.Equal(t, core.SystemAccountAddress, address)
		return user, nil
	}
	out := D16CanonicalMinimumGenesis(adapter, root, selected, m, h, limits)
	require.NotNil(t, out)
	require.Equal(t, hex.EncodeToString(selected.ProfileDigest[:]), out.ProfileSHA256)
	require.Equal(t, hex.EncodeToString(selected.ReleaseDigest[:]), out.ReleaseSHA256)
	require.Equal(t, selected.MaxEverTokens, out.MaxEverTokens)
	require.Equal(t, selected.RegistryProofBytes, out.RegistryProofBytes)
	require.True(t, out.PublicOperandsMatch)
	require.True(t, *out.PlaneNormalAtZero)
	require.Zero(t, *out.LocalMembershipCount)
	// A detached populated membership count is reported verbatim rather than
	// normalized to the genesis expectation. It is not evidence of a real store.
	values[localMembershipCountKey] = binary.BigEndian.AppendUint64(nil, 2)
	populated := D16CanonicalMinimumGenesis(adapter, root, selected, m, h, limits)
	require.Equal(t, uint64(2), *populated.LocalMembershipCount)
	require.Equal(t, uint64(1), *out.ActionClassCount)
	require.True(t, *out.ActionClassesMatch)
	require.True(t, *out.ReservedManagerVerified)
	require.True(t, out.BudgetLimits.MatchesSelection)
	require.Equal(t, limits.Records, out.BudgetLimits.Records)

	// Detached, ordinary availability representations: a valid minimum
	// profile from which a separate optional observation is unavailable,
	// and an ordinary baseline view with no DRWA genesis inputs at all.
	delete(values, localMembershipCountKey)
	partial := D16CanonicalMinimumGenesis(adapter, root, selected, m, h, limits)
	require.NotNil(t, partial)
	require.True(t, *partial.PlaneNormalAtZero)
	require.Nil(t, partial.LocalMembershipCount)
	values = map[string][]byte{}
	require.Nil(t, D16CanonicalMinimumGenesis(adapter, root, config.DRWAMinimumGenesis{}, m, h, limits))

	// The same detached ordinary baseline can have an explicitly empty
	// account trie before genesis. It has no committed minimum to report.
	empty := &stateMock.AccountsStub{RootHashCalled: func() ([]byte, error) {
		return common.EmptyTrieHash, nil
	}}
	require.Nil(t, D16CanonicalMinimumGenesis(empty, common.EmptyTrieHash, config.DRWAMinimumGenesis{}, m, h, limits))

	// A populated ordinary baseline may also lack the protocol system
	// account entirely. Use the native owner's ordinary not-found result;
	// no genesis operands or authority are created to fill that absence.
	adapter.GetExistingAccountCalled = func(address []byte) (vmcommon.AccountHandler, error) {
		require.Equal(t, core.SystemAccountAddress, address)
		return nil, state.ErrAccNotFound
	}
	require.Nil(t, D16CanonicalMinimumGenesis(adapter, root, config.DRWAMinimumGenesis{}, m, h, limits))
}
