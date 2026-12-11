package dblookupext

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/testscommon/genericMocks"
	"github.com/multiversx/mx-chain-go/testscommon/marshallerMock"
	storageStubs "github.com/multiversx/mx-chain-go/testscommon/storage"
	"github.com/stretchr/testify/require"
)

// Ordinary epoch index codec failure must not change an already recorded
// entry or turn an unrecorded entry into a successful read. An injected
// dependency error exercises this without crafting data or touching a node.
func TestQualSP219OrdinaryEpochIndexCodecFailure(t *testing.T) {
	storer := genericMocks.NewStorerMockWithEpoch(0)
	good := newHashToEpochIndex(storer, &marshal.GogoProtoMarshalizer{})
	failing := newHashToEpochIndex(storer, &marshallerMock.MarshalizerMock{Fail: true})
	existing := []byte("ordinary-existing-entry")
	newEntry := []byte("ordinary-new-entry")

	require.NoError(t, good.saveEpochByHash(existing, 7))
	before, err := storer.Get(existing)
	require.NoError(t, err)

	value, err := failing.getEpochByHash(existing)
	require.ErrorIs(t, err, marshallerMock.ErrMockMarshalizer)
	require.Zero(t, value)
	require.ErrorIs(t, failing.saveEpochByHash(existing, 8), marshallerMock.ErrMockMarshalizer)
	require.ErrorIs(t, failing.saveEpochByHash(newEntry, 8), marshallerMock.ErrMockMarshalizer)

	after, err := storer.Get(existing)
	require.NoError(t, err)
	require.Equal(t, before, after)
	value, err = good.getEpochByHash(existing)
	require.NoError(t, err)
	require.EqualValues(t, 7, value)
	_, err = good.getEpochByHash(newEntry)
	require.EqualError(t, err, "StorerMock: not found; key = 6f7264696e6172792d6e65772d656e747279, epoch = 0")
	still, err := storer.Get(existing)
	require.NoError(t, err)
	require.Equal(t, before, still)
}

// The ordinary public metadata reader reports missing index/storage values
// and preserves codec errors, while the writer reports storage errors.
// Only independent in-memory repositories and inert metadata are used.
func TestQualSP219OrdinaryHistoryMetadataIO(t *testing.T) {
	args := createMockHistoryRepoArgs(4)
	codec := &marshal.GogoProtoMarshalizer{}
	args.Marshalizer = codec
	repo, err := NewHistoryRepository(args)
	require.NoError(t, err)

	hash := []byte("ordinary-history-metadata")
	metadata := &MiniblockMetadata{Epoch: 4, Round: 9}
	// The mock's ordinary missing-key errors include the exact key and epoch.
	missing := "StorerMock: not found; key = 6f7264696e6172792d686973746f72792d6d65746164617461, epoch = 4"
	got, err := repo.GetMiniblockMetadataByMiniblockHash(hash)
	require.EqualError(t, err, missing)
	require.Nil(t, got)
	_, err = args.EpochByHashStorer.Get(hash)
	require.EqualError(t, err, missing)

	require.NoError(t, repo.epochByHashIndex.saveEpochByHash(hash, metadata.Epoch))
	before, err := args.EpochByHashStorer.Get(hash)
	require.NoError(t, err)
	got, err = repo.GetMiniblockMetadataByMiniblockHash(hash)
	require.EqualError(t, err, missing)
	require.Nil(t, got)
	after, err := args.EpochByHashStorer.Get(hash)
	require.NoError(t, err)
	require.Equal(t, before, after)
	require.NoError(t, repo.putMiniblockMetadata(hash, metadata))

	repo.marshalizer = &marshallerMock.MarshalizerMock{Fail: true}
	got, err = repo.GetMiniblockMetadataByMiniblockHash(hash)
	require.ErrorIs(t, err, marshallerMock.ErrMockMarshalizer)
	require.Nil(t, got)
	require.ErrorIs(t, repo.putMiniblockMetadata(hash, metadata), marshallerMock.ErrMockMarshalizer)

	repo.marshalizer = codec
	got, err = repo.GetMiniblockMetadataByMiniblockHash(hash)
	require.NoError(t, err)
	require.Equal(t, metadata, got)

	storeErr := errors.New("ordinary storage unavailable")
	args.MiniblocksMetadataStorer = &storageStubs.StorerStub{
		PutInEpochCalled: func(key, data []byte, epoch uint32) error {
			require.Equal(t, hash, key)
			require.Equal(t, metadata.Epoch, epoch)
			var stored MiniblockMetadata
			require.NoError(t, codec.Unmarshal(&stored, data))
			require.Equal(t, metadata, &stored)
			return storeErr
		},
	}
	unavailable, err := NewHistoryRepository(args)
	require.NoError(t, err)
	require.ErrorIs(t, unavailable.putMiniblockMetadata(hash, metadata), storeErr)
}
