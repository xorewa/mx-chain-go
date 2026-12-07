package factory

import (
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"

	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/storage/mock"
	"github.com/multiversx/mx-chain-go/storage/storageunit"
	storageStub "github.com/multiversx/mx-chain-go/testscommon/storage"
	"github.com/stretchr/testify/require"
)

// Detached ordinary native storage construction only. No record writes or
// reads are performed. The existing fixture's actual constructors emit their
// placement metadata and one explicitly disabled index.
func TestQualD16OrdinaryOriginalStorageOwnershipConstructed(t *testing.T) {
	args := createMockArgument(t)
	args.CaptureOriginalStorageOwnership = true
	args.CreateTrieEpochRootHashStorer = false
	factory, err := NewStorageServiceFactory(args)
	require.NoError(t, err)
	service, err := factory.CreateForShard()
	require.NoError(t, err)
	defer func() { require.NoError(t, service.CloseAll()) }()
	root := args.PathManager.DatabasePath()
	owners := factory.OriginalStorageOwnership()
	rows, available := owners.Snapshot(service, root)
	require.True(t, available)
	require.Len(t, rows, len(service.GetAllStorers()))
	byUnit := make(map[dataRetriever.UnitType]string)
	for _, row := range rows {
		byUnit[row.Unit] = row.Placement
	}
	require.Equal(t, OriginalPlacementWithin, byUnit[dataRetriever.UserAccountsUnit])
	require.Equal(t, OriginalPlacementWithin, byUnit[dataRetriever.ReceiptsUnit])
	require.Equal(t, OriginalPlacementNone, byUnit[dataRetriever.TrieEpochRootHashUnit])
	require.Equal(t, OriginalPlacementWithin, byUnit[dataRetriever.TransactionUnit])

	t.Run("metachain explicit memory origin", func(t *testing.T) {
		args := createMockArgument(t)
		args.CaptureOriginalStorageOwnership = true
		args.ShardCoordinator = mock.NewShardCoordinatorMock(core.MetachainShardId, 3)
		args.Config.ReceiptsStorage.DB.Type = string(storageunit.MemoryDB)
		factory, err := NewStorageServiceFactory(args)
		require.NoError(t, err)
		service, err := factory.CreateForMeta()
		require.NoError(t, err)
		defer func() { require.NoError(t, service.CloseAll()) }()
		rows, available := factory.OriginalStorageOwnership().Snapshot(service, args.PathManager.DatabasePath())
		require.True(t, available)
		require.Len(t, rows, len(service.GetAllStorers()))
		byUnit := make(map[dataRetriever.UnitType]string)
		for _, row := range rows {
			byUnit[row.Unit] = row.Placement
		}
		require.Equal(t, OriginalPlacementWithin, byUnit[dataRetriever.UserAccountsUnit])
		require.Equal(t, OriginalPlacementNone, byUnit[dataRetriever.ReceiptsUnit])
		require.Equal(t, OriginalPlacementWithin, byUnit[dataRetriever.TrieEpochRootHashUnit])
	})
}

// Ordinary metadata lifecycle states: an unenrolled factory, a native owner
// not yet constructed, completed capture and a subsequent generation's unit.
// No store records or actual database roots are used.
func TestQualD16OrdinaryOriginalStorageOwnershipMetadataLifecycle(t *testing.T) {
	path, err := CreatePathManagerFromSinglePathString(t.TempDir())
	require.NoError(t, err)
	root := path.DatabasePath()
	require.Nil(t, newOriginalStorageOrigins(path, false))
	var ordinaryFactory *StorageServiceFactory
	require.Nil(t, ordinaryFactory.OriginalStorageOwnership())

	origins := newOriginalStorageOrigins(path, true)
	require.NotNil(t, origins)
	service := dataRetriever.NewChainStorer()
	rows, ok := origins.Snapshot(service, root)
	require.False(t, ok)
	require.Nil(t, rows)

	receipts := &storageStub.StorerStub{}
	another := &storageStub.StorerStub{}
	service.AddStorer(dataRetriever.ReceiptsUnit, receipts)
	service.AddStorer(dataRetriever.TrieEpochRootHashUnit, another)

	// Construction, followed by another epoch's (ordinary) notification.
	// The original placement snapshot must remain the initial one.
	persister := &persisterFactory{}
	origins.begin(persister)
	persister.originalOrigins.observe(filepath.Join(root, "ordinary-receipts"), false)
	origins.remember(receipts, persister)
	persister.originalOrigins.observe(filepath.Join(t.TempDir(), "ordinary-next"), false)
	require.Equal(t, OriginalPlacementWithin, persister.originalOrigins.finish())

	// A second unit is represented by the owning constructor's explicit
	// decision to use a nonpersistent implementation.
	origins.rememberPlacement(another, OriginalPlacementNone)
	rows, ok = origins.Snapshot(service, root)
	require.True(t, ok)
	require.Len(t, rows, 2)
	byUnit := make(map[dataRetriever.UnitType]string)
	for _, row := range rows {
		byUnit[row.Unit] = row.Placement
	}
	require.Equal(t, OriginalPlacementWithin, byUnit[dataRetriever.ReceiptsUnit])
	require.Equal(t, OriginalPlacementNone, byUnit[dataRetriever.TrieEpochRootHashUnit])

	// An ordinary separately configured database is a different source,
	// not evidence for this generation. It remains represented as unknown.
	separate := &originalPersisterOrigins{root: root}
	separate.observe(filepath.Join(t.TempDir(), "ordinary-different-database"), false)
	require.Equal(t, OriginalPlacementUnknown, separate.finish())
	// The upstream ordinary path manager also supports relative configured
	// paths. Such a configuration is still valid for ordinary storage, but
	// cannot bind an absolute original-generation declaration.
	relative := &originalPersisterOrigins{root: "ordinary-db"}
	relative.observe(filepath.Join("ordinary-db", "receipts"), false)
	require.Equal(t, OriginalPlacementUnknown, relative.finish())

	rows, ok = origins.Snapshot(service, t.TempDir())
	require.True(t, ok)
	for _, row := range rows {
		require.Equal(t, OriginalPlacementUnknown, row.Placement)
	}

	// Mere availability of a storage owner does not imply that capture has
	// started. Its honest metadata is still unobserved.
	var noCapture *OriginalStorageOrigins
	noCapture.begin(persister)
	noCapture.remember(receipts, persister)
	noCapture.rememberPlacement(receipts, OriginalPlacementNone)
	var noPersisterCapture *originalPersisterOrigins
	noPersisterCapture.observe(filepath.Join(root, "ordinary"), false)
	require.Equal(t, OriginalPlacementUnknown, noPersisterCapture.finish())
	require.Equal(t, OriginalPlacementUnknown, (&originalPersisterOrigins{root: root}).finish())
}
