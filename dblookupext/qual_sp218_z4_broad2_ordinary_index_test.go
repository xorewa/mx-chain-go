package dblookupext

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"
)

// Exercise the public historical metadata reader against an in-memory index.
func TestQualSP218Z4Broad2OrdinaryHistoryReadback(t *testing.T) {
	args := createMockHistoryRepoArgs(12)
	args.Marshalizer = &marshal.GogoProtoMarshalizer{}
	repo, err := NewHistoryRepository(args)
	require.NoError(t, err)
	metadata := &MiniblockMetadata{
		Epoch: 12, Round: 83, HeaderNonce: 79,
		SourceShardID: 1, DestinationShardID: 1,
		HeaderHash: []byte("ordinary header"), MiniblockHash: []byte("ordinary miniblock"),
		Type: int32(block.TxBlock),
	}
	require.NoError(t, repo.epochByHashIndex.saveEpochByHash(metadata.MiniblockHash, metadata.Epoch))
	require.NoError(t, repo.putMiniblockMetadata(metadata.MiniblockHash, metadata))
	actual, err := repo.GetMiniblockMetadataByMiniblockHash(metadata.MiniblockHash)
	require.NoError(t, err)
	require.Equal(t, metadata, actual)
	require.NotSame(t, metadata, actual)
	epoch, err := repo.GetEpochByHash(metadata.MiniblockHash)
	require.NoError(t, err)
	require.Equal(t, metadata.Epoch, epoch)
}
