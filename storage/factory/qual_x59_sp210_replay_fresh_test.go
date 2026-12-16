package factory

import (
	"crypto/sha256"
	"testing"

	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/stretchr/testify/require"
)

func TestQualX59SP210FreshReplayArchiveIsEmptyAndPendingIsWithheld(t *testing.T) {
	args := createMockArgument(t)
	args.RetainDRWAReplayHistory = true
	args.DRWAReplayHashSize = sha256.Size
	factory, err := NewStorageServiceFactory(args)
	require.NoError(t, err)
	service, err := factory.CreateForShard()
	require.NoError(t, err)
	archive := service.(*replayHistoryService)
	iter := archive.history.NewIterator(nil, nil)
	require.False(t, iter.Next(), "fresh archive has a prior key")
	require.NoError(t, iter.Error())
	iter.Release()

	data := []byte("bootstrap-only candidate")
	hash := sha256.Sum256(data)
	require.NoError(t, SaveDRWAReplayRecords(service, []DRWAReplayRecord{{Unit: dataRetriever.MetaBlockUnit, Key: hash[:], Data: data}}, 71, hash[:]))
	iter = archive.history.NewIterator(nil, nil)
	require.True(t, iter.Next())
	require.Equal(t, replayPendingBatchPrefix, iter.Key()[0])
	require.False(t, iter.Next(), "staged batch created a servable archive key")
	require.NoError(t, iter.Error())
	iter.Release()
	require.ErrorContains(t, CommitDRWAReplayRecords(service, 71, hash[:]), "not published")
	header, err := service.GetStorer(dataRetriever.MetaBlockUnit)
	require.NoError(t, err)
	_, err = header.Get(hash[:])
	require.True(t, storage.IsNotFoundInStorageErr(err), "unpublished bootstrap record served: %v", err)
	require.NoError(t, service.CloseAll())

	factory, err = NewStorageServiceFactory(args)
	require.NoError(t, err)
	reopened, err := factory.CreateForShard()
	require.NoError(t, err)
	defer func() { require.NoError(t, reopened.CloseAll()) }()
	history := reopened.(*replayHistoryService)
	iter = history.history.NewIterator(nil, nil)
	require.True(t, iter.Next(), "staged batch lost before native snapshot")
	require.Equal(t, replayPendingBatchPrefix, iter.Key()[0])
	require.False(t, iter.Next())
	require.NoError(t, iter.Error())
	iter.Release()
	header, err = reopened.GetStorer(dataRetriever.MetaBlockUnit)
	require.NoError(t, err)
	_, err = header.Get(hash[:])
	require.True(t, storage.IsNotFoundInStorageErr(err), "reopen served unpublished bootstrap record: %v", err)
}
