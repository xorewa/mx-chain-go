package pruning_test

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/storage/factory"
	"github.com/multiversx/mx-chain-go/storage/pruning"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/stretchr/testify/require"
)

func TestFullHistoryUnprunedExactEpochColdReopen(t *testing.T) {
	const currentEpoch uint32 = 7
	const futureEpoch = currentEpoch + 2
	dir := t.TempDir()
	pathForEpoch := func(epoch uint32) string {
		return filepath.Join(dir, fmt.Sprint(epoch))
	}
	key, current, future := []byte("execution result"), []byte("epoch seven"), []byte("epoch nine")
	fault := &os.PathError{Op: "read", Path: "result", Err: os.ErrPermission}
	var failRead, failClose bool
	closeFault := &os.PathError{Op: "close", Path: "selected execution result", Err: os.ErrPermission}
	var opened []string
	open := func() *pruning.FullHistoryPruningStorer {
		args := getDefaultArgs()
		args.PruningEnabled = false
		args.EpochsData.StartingEpoch = currentEpoch
		args.PersistersTracker = pruning.NewPersistersTracker(args.EpochsData)
		args.PathManager = &testscommon.PathManagerStub{PathForEpochCalled: func(_ string, epoch uint32, _ string) string {
			return pathForEpoch(epoch)
		}}
		nativeFactory, err := factory.NewPersisterFactory(config.DBConfig{
			Type: "LvlDB", BatchDelaySeconds: 1, MaxBatchSize: 1, MaxOpenFiles: 10,
		})
		require.NoError(t, err)
		args.PersisterFactory = &r22FullHistoryFaultFactory{
			DbFactoryHandler: nativeFactory,
			open: func(path string, key []byte) (storage.PersisterReader, error) {
				reader, err := nativeFactory.OpenExistingForKey(path, key)
				if err != nil {
					return nil, err
				}
				opened = append(opened, path)
				return &r22FullHistoryReadFault{PersisterReader: reader, read: func(k []byte) ([]byte, error) {
					if failRead {
						return nil, fault
					}
					return reader.Get(k)
				}, close: func() error {
					err := reader.Close()
					if failClose && err == nil {
						return closeFault
					}
					return err
				}}, nil
			},
		}
		store, err := pruning.NewFullHistoryPruningStorer(pruning.FullHistoryStorerArgs{
			StorerArgs: args, NumOfOldActivePersisters: 2,
		})
		require.NoError(t, err)
		return store
	}

	func() {
		writer := open()
		defer func() { require.NoError(t, writer.Close()) }()
		require.NoError(t, writer.PutInEpoch(key, current, currentEpoch))
		require.NoError(t, writer.PutInEpoch(key, future, futureEpoch))
	}()
	require.FileExists(t, filepath.Join(pathForEpoch(currentEpoch), "CURRENT"))
	require.FileExists(t, filepath.Join(pathForEpoch(futureEpoch), "CURRENT"))

	cold := open()
	t.Cleanup(func() { require.NoError(t, cold.Close()) })
	opened = nil
	legacy, legacyErr := cold.GetFromEpoch(key, currentEpoch)
	require.ErrorIs(t, legacyErr, storage.ErrPersisterNotFoundForEpoch)
	require.Nil(t, legacy)

	// The real future database must be refused before the mount is opened.
	raw, err := cold.GetFromEpochWithReadCause(key, futureEpoch)
	require.Equal(t, storage.ErrPersisterNotFoundForEpoch, err)
	require.Nil(t, raw)
	raw, err = cold.GetFromEpochWithReadCause(key, currentEpoch-1)
	require.Equal(t, storage.ErrPersisterNotFoundForEpoch, err)
	require.Nil(t, raw)
	require.NoDirExists(t, pathForEpoch(currentEpoch-1))
	require.Empty(t, opened)

	raw, err = cold.GetFromEpochWithReadCause(key, currentEpoch)
	require.NoError(t, err, "exact read must reopen the native nonzero PutInEpoch database")
	require.Equal(t, current, raw)
	require.Equal(t, []string{pathForEpoch(currentEpoch)}, opened)

	legacy, err = cold.GetFromEpoch(key, currentEpoch)
	require.EqualError(t, err, legacyErr.Error())
	require.Nil(t, legacy)
	require.Equal(t, []string{pathForEpoch(currentEpoch)}, opened)

	raw, err = cold.GetFromEpochWithReadCause([]byte("absent result"), currentEpoch)
	require.Equal(t, storage.ErrKeyNotFound, err)
	require.Nil(t, raw)
	failRead = true
	raw, err = cold.GetFromEpochWithReadCause(key, currentEpoch)
	require.Same(t, fault, err)
	require.Nil(t, raw)
	failRead = false
	failClose = true
	raw, err = cold.GetFromEpochWithReadCause(key, currentEpoch)
	require.ErrorIs(t, err, storage.ErrPersisterAccess)
	require.ErrorIs(t, err, closeFault)
	require.Nil(t, raw, "a failed close cannot return a successful writer receipt")
	failClose = false
	cold.SetEpochForPutOperation(futureEpoch)
	raw, err = cold.GetFromEpochWithReadCause(key, futureEpoch)
	require.NoError(t, err)
	require.Equal(t, future, raw)
	require.Equal(t, []string{pathForEpoch(currentEpoch), pathForEpoch(currentEpoch), pathForEpoch(currentEpoch), pathForEpoch(currentEpoch), pathForEpoch(futureEpoch)}, opened)
}

type r22FullHistoryFaultFactory struct {
	pruning.DbFactoryHandler
	open func(string, []byte) (storage.PersisterReader, error)
}

func (f *r22FullHistoryFaultFactory) OpenExistingForKey(path string, key []byte) (storage.PersisterReader, error) {
	return f.open(path, key)
}

type r22FullHistoryReadFault struct {
	storage.PersisterReader
	read  func([]byte) ([]byte, error)
	close func() error
}

func (p *r22FullHistoryReadFault) Get(key []byte) ([]byte, error) {
	return p.read(key)
}

func (p *r22FullHistoryReadFault) Close() error {
	return p.close()
}
