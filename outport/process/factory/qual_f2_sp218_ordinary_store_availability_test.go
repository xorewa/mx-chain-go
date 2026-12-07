package factory

import (
	"path/filepath"
	"testing"

	outportcore "github.com/multiversx/mx-chain-core-go/data/outport"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/outport/process"
	"github.com/multiversx/mx-chain-go/storage/cache"
	"github.com/multiversx/mx-chain-go/storage/database"
	"github.com/multiversx/mx-chain-go/storage/storageunit"
	"github.com/stretchr/testify/require"
)

// Construct the ordinary reporting component against its existing native
// storage service, first empty and then with the actual local storage unit.
// No block, transaction, fee computation, or enabled report is executed.
func TestQualF2SP218OrdinaryOutportFactoryNativeStoreAvailability(t *testing.T) {
	store := dataRetriever.NewChainStorer()
	defer func() { require.NoError(t, store.CloseAll()) }()
	args := createArgOutportDataProviderFactory()
	args.StorageService = store

	// An unconfigured outport can return its ordinary empty DTO without storage.
	args.HasDrivers = false
	disabledProvider, err := CreateOutportDataProvider(args)
	require.NoError(t, err)
	require.False(t, disabledProvider.IsInterfaceNil())
	empty, err := disabledProvider.PrepareOutportSaveBlockData(process.ArgPrepareOutportSaveBlockData{})
	require.NoError(t, err)
	require.Equal(t, &outportcore.OutportBlockWithHeaderAndBody{}, empty)

	// The enabled factory requires the existing named native unit.
	args.HasDrivers = true
	missing, err := CreateOutportDataProvider(args)
	require.ErrorIs(t, err, dataRetriever.ErrStorerNotFound)
	require.Nil(t, missing)

	cacher, err := cache.NewLRUCache(16)
	require.NoError(t, err)
	db, err := database.NewSerialDB(filepath.Join(t.TempDir(), "ordinary-report-store"), 1, 10, 4, 0)
	require.NoError(t, err)
	unit, err := storageunit.NewStorageUnit(cacher, db)
	require.NoError(t, err)
	store.AddStorer(dataRetriever.TransactionUnit, unit)
	selected, err := store.GetStorer(dataRetriever.TransactionUnit)
	require.NoError(t, err)
	require.Same(t, unit, selected)

	enabled, err := CreateOutportDataProvider(args)
	require.NoError(t, err)
	require.NotNil(t, enabled)
	require.False(t, enabled.IsInterfaceNil())
}

// Two configuration dependencies are required only by the ordinary enabled
// constructor. They are not replacements for feature or execution decisions.
func TestQualF2SP218OrdinaryOutportFactoryDependencyAvailability(t *testing.T) {
	t.Run("epoch configuration unavailable", func(t *testing.T) {
		args := createArgOutportDataProviderFactory()
		args.HasDrivers = true
		args.EnableEpochsHandler = nil
		got, err := CreateOutportDataProvider(args)
		require.ErrorIs(t, err, process.ErrNilEnableEpochsHandler)
		require.Nil(t, got)
	})
	t.Run("report order provider unavailable", func(t *testing.T) {
		args := createArgOutportDataProviderFactory()
		args.HasDrivers = true
		args.ExecutionOrderGetter = nil
		got, err := CreateOutportDataProvider(args)
		require.ErrorIs(t, err, process.ErrNilExecutionOrderGetter)
		require.Nil(t, got)
	})
}
