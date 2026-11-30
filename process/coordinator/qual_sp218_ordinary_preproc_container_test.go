package coordinator

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/process/factory/containers"
	"github.com/multiversx/mx-chain-go/testscommon/preprocMocks"
	"github.com/stretchr/testify/require"
)

func TestQualSP218OrdinaryPreprocessorContainerReadback(t *testing.T) {
	container := containers.NewPreProcessorsContainer()
	tx := &preprocMocks.PreProcessorMock{}
	scr := &preprocMocks.PreProcessorMock{}
	require.NoError(t, container.Add(block.SmartContractResultBlock, scr))
	require.NoError(t, container.Add(block.TxBlock, tx))

	data, err := newPreProcData(container)
	require.NoError(t, err)
	require.Equal(t, []block.Type{block.TxBlock, block.SmartContractResultBlock}, data.keysTxPreProcs)
	require.Same(t, tx, data.getPreProcessor(block.TxBlock))
	require.Same(t, scr, data.getPreProcessor(block.SmartContractResultBlock))
}
