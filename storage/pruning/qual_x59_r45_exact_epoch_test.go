package pruning_test

import (
	"fmt"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/storage/factory"
	"github.com/multiversx/mx-chain-go/storage/pruning"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/stretchr/testify/require"
)

func TestQualX59R45FullHistoryExactEpochDoesNotFallback(t *testing.T) {
	dir := t.TempDir()
	args := getDefaultArgs()
	args.PruningEnabled = true
	args.EpochsData.StartingEpoch = 7
	args.PersistersTracker = pruning.NewPersistersTracker(args.EpochsData)
	args.PathManager = &testscommon.PathManagerStub{PathForEpochCalled: func(_ string, epoch uint32, _ string) string {
		return filepath.Join(dir, fmt.Sprint(epoch))
	}}
	var err error
	args.PersisterFactory, err = factory.NewPersisterFactory(config.DBConfig{
		Type: "LvlDB", BatchDelaySeconds: 1, MaxBatchSize: 128, MaxOpenFiles: 8,
	})
	require.NoError(t, err)
	storer, err := pruning.NewFullHistoryPruningStorer(pruning.FullHistoryStorerArgs{
		StorerArgs: args, NumOfOldActivePersisters: 1,
	})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, storer.Close()) })

	key := []byte("selected epoch record")
	oldRecord, newRecord := []byte("epoch seven"), []byte("epoch eight")
	require.NoError(t, storer.PutInEpoch(key, oldRecord, 7))
	require.NoError(t, storer.PutInEpoch(key, newRecord, 8))
	storer.ClearCache()

	got, err := storer.GetFromExactEpoch(key, 7)
	require.NoError(t, err)
	require.Equal(t, oldRecord, got)
	got, err = storer.GetFromExactEpoch(key, 8)
	require.NoError(t, err)
	require.Equal(t, newRecord, got)
	got, err = storer.GetFromExactEpoch(key, 12)
	require.ErrorIs(t, err, storage.ErrPersisterNotFoundForEpoch)
	require.Nil(t, got)
}
