package processing

import (
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	factoryMock "github.com/multiversx/mx-chain-go/factory/mock"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/process/drwa/d16qualification"
	storageFactory "github.com/multiversx/mx-chain-go/storage/factory"
	"github.com/stretchr/testify/require"
)

// Metadata-only detached construction response from the existing data-owner
// contract, not an actual state observation or qualification.
type qualOriginalStorageDataOwner struct {
	*factoryMock.DataComponentsMock
	root string
	rows []storageFactory.OriginalStorageOrigin
}

func (m *qualOriginalStorageDataOwner) D16OriginalStorageOrigins(root string) ([]storageFactory.OriginalStorageOrigin, bool) {
	return m.rows, root == m.root
}

func TestQualD16OrdinaryOriginalOwnershipRepresentation(t *testing.T) {
	root := "/ordinary-detached-original"
	data := &qualOriginalStorageDataOwner{
		DataComponentsMock: &factoryMock.DataComponentsMock{}, root: root,
		rows: []storageFactory.OriginalStorageOrigin{
			{Unit: dataRetriever.ReceiptsUnit, Placement: storageFactory.OriginalPlacementWithin},
			{Unit: dataRetriever.UserAccountsUnit, Placement: storageFactory.OriginalPlacementWithin},
			{Unit: dataRetriever.TrieEpochRootHashUnit, Placement: storageFactory.OriginalPlacementNone},
			{Unit: dataRetriever.DRWAFinalityEvidenceRetentionUnit, Placement: storageFactory.OriginalPlacementUnknown},
		},
	}
	pcf := &processComponentsFactory{data: data, drwaInitialProgrammeStartup: &config.DRWAInitialProgrammeStartup{OriginalDatabasePath: root}}
	o := d16qualification.PreGenesis(d16qualification.Binding{}, time.UnixMilli(1720000000000), common.EmptyTrieHash, 0)
	scopes, intents, creation := drwa.D16OriginalAccountInventory(core.MetachainShardId, common.EmptyTrieHash, true)
	o.ClassScopes = scopes
	o.Classes.Intents = *intents
	o.Classes.ImmutableCreation = *creation
	got := pcf.d16OriginalOwnership(core.MetachainShardId, o, true)
	require.True(t, got.NativeStorageRosterObserved)
	require.True(t, got.OriginalStoreObservedEmpty)
	require.True(t, got.AccountRootObservedEmpty)
	require.Len(t, got.Origins, 6)
	require.Len(t, got.Classes, 10)
	origins := make(map[string]d16qualification.OriginalOriginDisposition)
	for _, origin := range got.Origins {
		origins[origin.UnitKind] = origin
	}
	require.Equal(t, "observed_empty_native_account_scope", origins["NativeAccountRoot"].Disposition)
	require.Equal(t, "observed_empty_original_store_scope", origins["ReceiptsUnit"].Disposition)
	require.Equal(t, []string{"pending_work", "replay"}, origins["ReceiptsUnit"].ClassIDs)
	require.Equal(t, "source_explicit_not_applicable", origins["TrieEpochRootHashUnit"].Disposition)
	require.Equal(t, "unknown", origins["TrieEpochRootHashUnit"].ClassRelationship)
	require.Equal(t, "unknown", origins["DRWAFinalityEvidenceRetentionUnit"].Disposition)
	require.Equal(t, "unknown", origins["NativeReceiptAllocation"].Disposition)
	classes := make(map[string]d16qualification.OriginalClassOwnership)
	for _, class := range got.Classes {
		classes[class.ClassID] = class
	}
	require.Equal(t, "existing_native_empty_class_declaration", classes["intents"].Disposition)
	require.Equal(t, "existing_native_empty_class_declaration", classes["immutable_creation_properties"].Disposition)
	require.Equal(t, "unknown", classes["pending_work"].Disposition)
	require.Contains(t, classes["pending_work"].SourceKinds, "ReceiptsUnit")
	require.Contains(t, classes["pending_work"].SourceKinds, "NativeReceiptAllocation")
	require.Equal(t, "unknown", classes["replay"].Disposition)
	require.Equal(t, "unknown", classes["parser_references"].Disposition)
	require.Equal(t, "unknown", classes["continuation_entitlements"].Disposition)
	require.Equal(t, "unknown", classes["authority_versions_and_threshold_effectivity"].Disposition)
}
