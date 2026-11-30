package smartContract

import (
	"errors"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/testscommon/dblookupext"
	storageStubs "github.com/multiversx/mx-chain-go/testscommon/storage"
	"github.com/stretchr/testify/require"
	"testing"
)

func TestQualSP218Z4ContOrdinaryQueryLastCompletedBlock(t *testing.T) {
	marshalizer := &marshal.GogoProtoMarshalizer{}
	executedHash, executedRoot := []byte("completed header"), []byte("completed root")
	proposedHash := []byte("next header")
	completed := &block.HeaderV3{Nonce: 27, Epoch: 8, LastExecutionResult: &block.ExecutionResultInfo{}}
	completedBytes, err := marshalizer.Marshal(completed)
	require.NoError(t, err)
	proposed := &block.HeaderV3{Nonce: 28, Epoch: 8, LastExecutionResult: &block.ExecutionResultInfo{
		ExecutionResult: &block.BaseExecutionResult{HeaderHash: executedHash, RootHash: executedRoot},
	}}
	resultLookups, headerLookups := 0, 0
	service := &SCQueryService{
		shardCoordinator:  mock.NewMultiShardsCoordinatorMock(2),
		marshaller:        marshalizer,
		historyRepository: &dblookupext.HistoryRepositoryStub{IsEnabledCalled: func() bool { return false }},
		storageService: &storageStubs.ChainStorerStub{GetStorerCalled: func(unit dataRetriever.UnitType) (storage.Storer, error) {
			switch unit {
			case dataRetriever.ExecutionResultsUnit:
				return &storageStubs.StorerStub{GetCalled: func(key []byte) ([]byte, error) {
					require.Equal(t, proposedHash, key)
					resultLookups++
					return nil, errors.New("execution result not yet stored")
				}}, nil
			case dataRetriever.BlockHeaderUnit:
				return &storageStubs.StorerStub{GetCalled: func(key []byte) ([]byte, error) {
					require.Equal(t, executedHash, key)
					headerLookups++
					return completedBytes, nil
				}}, nil
			default:
				t.Fatalf("unexpected storage unit %v", unit)
				return nil, nil
			}
		}},
	}
	header, root, hash, err := service.getHeaderAndRootHashForBlockV3(proposed, proposedHash)
	require.NoError(t, err)
	require.Equal(t, completed.GetNonce(), header.GetNonce())
	require.Equal(t, completed.GetEpoch(), header.GetEpoch())
	require.Equal(t, executedRoot, root)
	require.Equal(t, executedHash, hash)
	require.Equal(t, 1, resultLookups)
	require.Equal(t, 1, headerLookups)
}
