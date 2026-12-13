package sync

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/testscommon"
	pools "github.com/multiversx/mx-chain-go/testscommon/dataRetriever"
	"github.com/multiversx/mx-chain-go/testscommon/processMocks"
	"github.com/stretchr/testify/require"
)

func TestQualX31NativeBootstrapReplayPropagatesMissingIntermediateHeader(t *testing.T) {
	executedHash := []byte("last-executed-header")
	missingHash := []byte("missing-native-replay-predecessor")
	anchorHash := []byte("selected-anchor")
	last := &block.HeaderV3{Nonce: 7}
	anchor := &block.HeaderV3{
		Nonce: 10, Epoch: 4, PrevHash: missingHash,
		LastExecutionResult: &block.ExecutionResultInfo{ExecutionResult: &block.BaseExecutionResult{
			HeaderNonce: last.GetNonce(), HeaderHash: executedHash,
		}},
	}
	dataPools := pools.NewPoolsHolderMock()
	dataPools.Headers().AddHeader(executedHash, last)
	chain := dataRetriever.NewChainStorer()
	chain.AddStorer(dataRetriever.BlockHeaderUnit, testscommon.CreateMemUnit())
	boot := &baseBootstrap{
		chainHandler: &testscommon.ChainHandlerStub{
			GetCurrentBlockHeaderCalled:     func() data.HeaderHandler { return anchor },
			GetCurrentBlockHeaderHashCalled: func() []byte { return anchorHash },
		},
		shardCoordinator: &mock.ShardCoordinatorStub{},
		marshalizer:      &marshal.GogoProtoMarshalizer{},
		headers:          dataPools.Headers(),
		poolsHolder:      dataPools,
		store:            chain,
		executionManager: &processMocks.ExecutionManagerMock{},
	}
	err := boot.prepareForSyncAtBoostrapIfNeeded()
	require.ErrorIs(t, err, process.ErrMissingHeader)
	require.False(t, boot.preparedForSync)
	require.False(t, boot.preparedForSyncAtBootstrap)
}
