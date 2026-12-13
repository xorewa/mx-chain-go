package pruning_test

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/storage/factory"
	"github.com/multiversx/mx-chain-go/storage/mock"
	"github.com/multiversx/mx-chain-go/storage/pruning"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/stretchr/testify/require"
)

func TestQualR22NativeExactEpochRead(t *testing.T) {
	key, value := []byte("selected result"), []byte("native result record")
	for _, mode := range []string{"unpruned", "pruned", "full_history_pruned", "full_history_unpruned"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			const epoch uint32 = 7
			path := func(epoch uint32) string { return filepath.Join(dir, fmt.Sprint(epoch)) }
			native, err := factory.NewPersisterFactory(config.DBConfig{
				Type: "LvlDB", BatchDelaySeconds: 1, MaxBatchSize: 128, MaxOpenFiles: 8,
			})
			require.NoError(t, err)
			args := getDefaultArgs()
			args.PersisterFactory = native
			args.PruningEnabled = mode == "pruned" || mode == "full_history_pruned"
			args.EpochsData.StartingEpoch = epoch
			args.PersistersTracker = pruning.NewPersistersTracker(args.EpochsData)
			args.PathManager = &testscommon.PathManagerStub{PathForEpochCalled: func(_ string, at uint32, _ string) string {
				return path(at)
			}}
			var storer interface {
				storage.Storer
				GetFromEpochWithReadCause([]byte, uint32) ([]byte, error)
			}
			if mode == "full_history_pruned" || mode == "full_history_unpruned" {
				storer, err = pruning.NewFullHistoryPruningStorer(pruning.FullHistoryStorerArgs{StorerArgs: args, NumOfOldActivePersisters: 1})
			} else {
				storer, err = pruning.NewPruningStorer(args)
			}
			require.NoError(t, err)
			defer func() { require.NoError(t, storer.Close()) }()
			require.NoError(t, storer.PutInEpoch(key, value, epoch))
			storer.ClearCache()
			raw, err := storer.GetFromEpochWithReadCause(key, epoch)
			require.NoError(t, err)
			require.Equal(t, value, raw)
			raw, err = storer.GetFromEpochWithReadCause([]byte("missing"), epoch)
			require.Equal(t, storage.ErrKeyNotFound, err)
			require.Nil(t, raw)

			if args.PruningEnabled {
				// The cache has the same key again, but the selected writer
				// epoch is absent and epoch fallback is forbidden.
				raw, err = storer.GetFromEpoch(key, epoch)
				require.NoError(t, err)
				require.Equal(t, value, raw)
				raw, err = storer.GetFromEpochWithReadCause(key, epoch+5)
				require.Equal(t, storage.ErrPersisterNotFoundForEpoch, err)
				require.Nil(t, raw)
				require.NoDirExists(t, path(epoch+5))
			}

			if mode == "unpruned" || mode == "full_history_unpruned" {
				// Ordinary Put belongs to epoch zero. The full-history
				// reader uses the ordinary path specifically for epoch zero.
				newKey := []byte("shared epoch zero")
				require.NoError(t, storer.Put(newKey, value))
				storer.ClearCache()
				raw, err = storer.GetFromEpochWithReadCause(newKey, 0)
				require.NoError(t, err)
				require.Equal(t, value, raw)
				require.FileExists(t, filepath.Join(path(0), "CURRENT"))
			}
		})
	}
}

func TestQualR22NativeExactEpochOpenFailure(t *testing.T) {
	fault := &os.PathError{Op: "open", Path: "native epoch writer", Err: os.ErrPermission}
	for _, fullHistory := range []bool{false, true} {
		t.Run(fmt.Sprint(fullHistory), func(t *testing.T) {
			dir := t.TempDir()
			absentPath := filepath.Join(dir, "5")
			args := getDefaultArgs()
			args.EpochsData = pruning.EpochArgs{StartingEpoch: 7, NumOfEpochsToKeep: 3, NumOfActivePersisters: 2}
			args.PersistersTracker = pruning.NewPersistersTracker(args.EpochsData)
			args.PathManager = &testscommon.PathManagerStub{PathForEpochCalled: func(_ string, at uint32, _ string) string {
				return filepath.Join(dir, fmt.Sprint(at))
			}}
			native, err := factory.NewPersisterFactory(config.DBConfig{Type: "LvlDB", BatchDelaySeconds: 1, MaxBatchSize: 1, MaxOpenFiles: 8})
			require.NoError(t, err)
			failOpen := false
			args.PersisterFactory = &mock.PersisterFactoryStub{
				CreateCalled: func(path string) (storage.Persister, error) {
					if failOpen && path == absentPath {
						return nil, fault
					}
					return native.Create(path)
				},
				PersisterExistsCalled: native.PersisterExists,
			}
			var storer interface {
				storage.Storer
				GetFromEpochWithReadCause([]byte, uint32) ([]byte, error)
			}
			if fullHistory {
				storer, err = pruning.NewFullHistoryPruningStorer(pruning.FullHistoryStorerArgs{StorerArgs: args, NumOfOldActivePersisters: 1})
			} else {
				storer, err = pruning.NewPruningStorer(args)
			}
			require.NoError(t, err)
			defer func() { require.NoError(t, storer.Close()) }()
			key, value := []byte("same key"), []byte("later writer bytes")
			require.NoError(t, storer.PutInEpoch(key, value, 7))
			require.FileExists(t, filepath.Join(absentPath, "CURRENT"))
			failOpen = true
			raw, err := storer.GetFromEpochWithReadCause(key, 5)
			require.ErrorIs(t, err, fault)
			require.NotErrorIs(t, err, storage.ErrKeyNotFound)
			require.Nil(t, raw)
			failOpen = false
			raw, err = storer.GetFromEpochWithReadCause(key, 5)
			require.Equal(t, storage.ErrKeyNotFound, err)
			require.Nil(t, raw)
			raw, err = storer.GetFromEpochWithReadCause(key, 7)
			require.NoError(t, err)
			require.Equal(t, value, raw)
		})
	}
}
