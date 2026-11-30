package smartContract

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/stretchr/testify/require"
)

type z4Broad2BasicChain struct{ data.ChainHandler }
type z4Broad2BasicForwarder struct {
	process.IntermediateTransactionHandler
}

func TestQualSP218Z4Broad2OrdinaryQueryBasicChainReadback(t *testing.T) {
	header := &block.HeaderV3{Nonce: 44, Epoch: 9}
	hash, root := []byte("completed header"), []byte("completed root")
	infoReads, headerReads := 0, 0
	stub := &testscommon.ChainHandlerStub{
		GetLastExecutedBlockInfoCalled:   func() (uint64, []byte, []byte) { infoReads++; return 44, hash, root },
		GetLastExecutedBlockHeaderCalled: func() data.HeaderHandler { headerReads++; return header },
	}
	service := &SCQueryService{mainBlockChain: &z4Broad2BasicChain{stub}}
	actual, actualRoot, actualHash, err := service.getCurrentBlockHeaderAndRootHashV3()
	require.NoError(t, err)
	require.Same(t, header, actual)
	require.Equal(t, root, actualRoot)
	require.Equal(t, hash, actualHash)
	require.Equal(t, 1, infoReads)
	require.Equal(t, 1, headerReads)
}

func TestQualSP218Z4Broad2OrdinaryOptionalTestAdapterReadback(t *testing.T) {
	args := createMockSmartContractProcessorArguments()
	args.ScrForwarder = &z4Broad2BasicForwarder{&mock.IntermediateTransactionHandlerMock{}}
	args.EnableEpochsHandler = enableEpochsHandlerMock.NewEnableEpochsHandlerStub()
	processor, err := NewSmartContractProcessor(args)
	require.NoError(t, err)
	adapter := NewTestScProcessor(processor)
	require.Empty(t, adapter.GetAllSCRs())
	require.Zero(t, adapter.GetGasRemaining())
	require.NoError(t, adapter.GetCompositeTestError())
}
