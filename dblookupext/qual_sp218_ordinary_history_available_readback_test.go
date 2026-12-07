package dblookupext

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing/sha256"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/testscommon/genericMocks"
	storageStubs "github.com/multiversx/mx-chain-go/testscommon/storage"
	"github.com/stretchr/testify/require"
)

// The historical reporter treats independently unavailable optional metadata as
// best-effort. The ordinary available record and its native location must
// still read back. Local dependency stubbing only; no actual state execution.
func TestQualSP218OrdinaryHistoryAvailableRecordReadback(t *testing.T) {
	const epoch uint32 = 3
	args := createMockHistoryRepoArgs(epoch)
	args.Marshalizer = &marshal.GogoProtoMarshalizer{}
	args.Hasher = sha256.NewSha256()

	makeMB := func(kind block.Type, label string) *block.MiniBlock {
		return &block.MiniBlock{
			Type: kind, SenderShardID: 0, ReceiverShardID: 0,
			TxHashes: [][]byte{args.Hasher.Compute(label)},
		}
	}
	available := makeMB(block.TxBlock, "ordinary available report")
	unavailable := makeMB(block.TxBlock, "ordinary unavailable report")
	unavailableIntra := makeMB(block.SmartContractResultBlock, "ordinary unavailable intra report")
	hash := func(mb *block.MiniBlock) []byte {
		value, err := core.CalculateHash(args.Marshalizer, args.Hasher, mb)
		require.NoError(t, err)
		return value
	}
	availableHash := hash(available)
	unavailableHash := hash(unavailable)
	unavailableIntraHash := hash(unavailableIntra)
	disk := genericMocks.NewStorerMockWithEpoch(epoch)
	unavailableErr := errors.New("ordinary metadata store unavailable")
	failed := 0
	args.MiniblocksMetadataStorer = &storageStubs.StorerStub{
		PutInEpochCalled: func(key, value []byte, writeEpoch uint32) error {
			require.Equal(t, epoch, writeEpoch)
			switch string(key) {
			case string(unavailableHash), string(unavailableIntraHash):
				failed++
				return unavailableErr
			default:
				require.Equal(t, availableHash, key)
				return disk.PutInEpoch(key, value, writeEpoch)
			}
		},
		GetFromEpochCalled: disk.GetFromEpoch,
	}

	repo, err := NewHistoryRepository(args)
	require.NoError(t, err)
	header := &block.Header{Epoch: epoch, Nonce: 7, Round: 8}
	headerHash := args.Hasher.Compute("ordinary report header")
	require.NoError(t, repo.RecordBlock(headerHash, header,
		&block.Body{MiniBlocks: []*block.MiniBlock{unavailable, available}},
		nil, nil, []*block.MiniBlock{unavailableIntra}, nil))
	require.Equal(t, 2, failed)

	metadata, err := repo.GetMiniblockMetadataByTxHash(available.TxHashes[0])
	require.NoError(t, err)
	require.Equal(t, &MiniblockMetadata{
		Type: int32(block.TxBlock), Epoch: epoch, HeaderHash: headerHash,
		MiniblockHash: availableHash, Round: header.Round, HeaderNonce: header.Nonce,
		SourceShardID: available.SenderShardID, DestinationShardID: available.ReceiverShardID,
	}, metadata)
	actualEpoch, err := repo.GetEpochByHash(headerHash)
	require.NoError(t, err)
	require.Equal(t, epoch, actualEpoch)

	for _, mb := range []*block.MiniBlock{unavailable, unavailableIntra} {
		metadata, err = repo.GetMiniblockMetadataByTxHash(mb.TxHashes[0])
		require.Error(t, err)
		require.Nil(t, metadata)
	}
}
