package factory

import (
	"testing"

	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/storage/databaseremover/disabled"
	"github.com/multiversx/mx-chain-go/storage/pruning"
	"github.com/stretchr/testify/require"
)

func TestX10ExecutionResultsRetainNativeFactoryOwnership(t *testing.T) {
	args := createMockArgument(t)
	args.CaptureOriginalStorageOwnership = true
	args.Config.ExecutionResultsStorage.DB.MaxBatchSize = 1
	factory, err := NewStorageServiceFactory(args)
	require.NoError(t, err)
	service, err := factory.CreateForShard()
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, service.CloseAll()) })

	writer, err := service.GetStorer(dataRetriever.ExecutionResultsUnit)
	require.NoError(t, err)
	require.IsType(t, (*pruning.DRWAWriterStorer)(nil), writer)
	protected := writer.(*pruning.DRWAWriterStorer)
	key, raw := []byte("synthetic native writer"), []byte("fixture payload")
	require.NoError(t, writer.PutInEpoch(key, raw, args.CurrentEpoch))
	ordinary, err := writer.GetFromEpoch(key, args.CurrentEpoch)
	require.NoError(t, err)
	require.Equal(t, raw, ordinary)
	require.NoError(t, protected.VerifyPersistedWriterBatch(args.CurrentEpoch, map[string][]byte{string(key): raw}))

	rows, ok := factory.OriginalStorageOwnership().Snapshot(service, args.PathManager.DatabasePath())
	require.True(t, ok)
	var placement string
	for _, row := range rows {
		if row.Unit == dataRetriever.ExecutionResultsUnit {
			placement = row.Placement
		}
	}
	require.Equal(t, OriginalPlacementWithin, placement)

	invalid, err := factory.createPruningStorerArgs(args.Config.ExecutionResultsStorage, disabled.NewDisabledCustomDatabaseRemover())
	require.NoError(t, err)
	invalid.EpochsData.NumOfActivePersisters = 0
	_, err = factory.createDRWAWriterStorer(invalid)
	require.ErrorIs(t, err, storage.ErrInvalidNumberOfPersisters)
}
