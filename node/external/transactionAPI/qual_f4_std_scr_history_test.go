package transactionAPI

import (
	"encoding/hex"
	"errors"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/dblookupext"
	"github.com/multiversx/mx-chain-go/storage"
	dblookupextMock "github.com/multiversx/mx-chain-go/testscommon/dblookupext"
	storageStubs "github.com/multiversx/mx-chain-go/testscommon/storage"
)

func TestQualF4StdOrdinaryTokenSCRHistory(t *testing.T) {
	txHash := []byte("ordinary-transaction")
	firstHash := []byte("first-result")
	secondHash := []byte("second-result")
	records := []*smartContractResult.SmartContractResult{
		{Nonce: 7, Value: big.NewInt(0), Data: []byte("ESDTTransfer@544f4b2d313233343536@0a"), OriginalTxHash: txHash},
		{Nonce: 8, Value: big.NewInt(0), Data: []byte("ESDTTransfer@544f4b2d313233343536@05"), OriginalTxHash: txHash, PrevTxHash: firstHash},
	}
	var historyErr, readErr error
	var reads []string
	args := createMockArgAPITransactionProcessor()
	args.HistoryRepository = &dblookupextMock.HistoryRepositoryStub{
		IsEnabledCalled: func() bool { return true },
		GetMiniblockMetadataByTxHashCalled: func(hash []byte) (*dblookupext.MiniblockMetadata, error) {
			require.Equal(t, firstHash, hash)
			return &dblookupext.MiniblockMetadata{Epoch: 11, Round: 50}, nil
		},
		GetEventsHashesByTxHashCalled: func(hash []byte, epoch uint32) (*dblookupext.ResultsHashesByTxHash, error) {
			require.Equal(t, txHash, hash)
			require.Equal(t, uint32(11), epoch)
			if historyErr != nil {
				return nil, historyErr
			}
			return &dblookupext.ResultsHashesByTxHash{
				ScResultsHashesAndEpoch: []*dblookupext.ScResultsHashesAndEpoch{
					{Epoch: 11, ScResultsHashes: [][]byte{firstHash}},
					{Epoch: 12, ScResultsHashes: [][]byte{secondHash}},
				},
			}, nil
		},
	}
	args.StorageService = &storageStubs.ChainStorerStub{
		GetStorerCalled: func(unit dataRetriever.UnitType) (storage.Storer, error) {
			require.Equal(t, dataRetriever.UnsignedTransactionUnit, unit)
			return &storageStubs.StorerStub{
				GetFromEpochCalled: func(hash []byte, epoch uint32) ([]byte, error) {
					reads = append(reads, string(hash))
					if string(hash) == string(firstHash) {
						require.Equal(t, uint32(11), epoch)
						return args.Marshalizer.Marshal(records[0])
					}
					require.Equal(t, secondHash, hash)
					require.Equal(t, uint32(12), epoch)
					if readErr != nil {
						return nil, readErr
					}
					return args.Marshalizer.Marshal(records[1])
				},
			}, nil
		},
	}
	processor, err := NewAPITransactionProcessor(args)
	require.NoError(t, err)
	tx, scr := hex.EncodeToString(txHash), hex.EncodeToString(firstHash)
	results, err := processor.GetSCRsByTxHash(tx, scr)
	require.NoError(t, err)
	require.Len(t, results, 2)
	require.Equal(t, []string{string(firstHash), string(secondHash)}, reads)
	for i, record := range records {
		require.Equal(t, hex.EncodeToString([]byte(reads[i])), results[i].Hash)
		require.Equal(t, tx, results[i].OriginalTxHash)
		require.Equal(t, record.Nonce, results[i].Nonce)
		require.Equal(t, string(record.Data), results[i].Data)
		require.Equal(t, record.Value, results[i].Value)
		require.Equal(t, hex.EncodeToString(record.PrevTxHash), results[i].PrevTxHash)
	}

	reads = nil
	historyErr = dblookupext.ErrNotFoundInStorage
	results, err = processor.GetSCRsByTxHash(tx, scr)
	require.NoError(t, err)
	require.NotNil(t, results)
	require.Empty(t, results)
	require.Empty(t, reads)

	historyErr = errors.New("history unavailable")
	results, err = processor.GetSCRsByTxHash(tx, scr)
	require.ErrorIs(t, err, historyErr)
	require.Nil(t, results)
	require.Empty(t, reads)

	historyErr = nil
	readErr = errors.New("result unavailable")
	results, err = processor.GetSCRsByTxHash(tx, scr)
	require.ErrorIs(t, err, errCannotLoadContractResults)
	require.Nil(t, results)
	require.Equal(t, []string{string(firstHash), string(secondHash)}, reads)
}
