package transactionAPI

import (
	"encoding/hex"
	"testing"

	"github.com/multiversx/mx-chain-go/dblookupext"
	dblookupextMock "github.com/multiversx/mx-chain-go/testscommon/dblookupext"
	"github.com/stretchr/testify/require"
)

func TestQualSP218Z4Broad3OrdinaryHistoryWithoutResults(t *testing.T) {
	txHash, lookupHash := []byte("ordinary record"), []byte("indexed record")
	args := createMockArgAPITransactionProcessor()
	args.HistoryRepository = &dblookupextMock.HistoryRepositoryStub{
		IsEnabledCalled: func() bool { return true },
		GetMiniblockMetadataByTxHashCalled: func(hash []byte) (*dblookupext.MiniblockMetadata, error) {
			require.Equal(t, lookupHash, hash)
			return &dblookupext.MiniblockMetadata{Epoch: 11, Round: 27}, nil
		},
		GetEventsHashesByTxHashCalled: func(hash []byte, epoch uint32) (*dblookupext.ResultsHashesByTxHash, error) {
			require.Equal(t, txHash, hash)
			require.Equal(t, uint32(11), epoch)
			return nil, dblookupext.ErrNotFoundInStorage
		},
	}
	proc, err := NewAPITransactionProcessor(args)
	require.NoError(t, err)
	result, err := proc.GetSCRsByTxHash(hex.EncodeToString(txHash), hex.EncodeToString(lookupHash))
	require.NoError(t, err)
	require.NotNil(t, result)
	require.Empty(t, result)
}
