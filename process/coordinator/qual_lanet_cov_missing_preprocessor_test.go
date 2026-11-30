package coordinator

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/preprocMocks"
)

// Lane T coverage (Contract §6), round 2, item 1:
// transactionCoordinator.CreateMbsAndProcessTransactionsFromMe L868 on
// 11a2f259ab, the missing-preprocessor return, whose result list gained an
// error channel for DS02-M7.
//
// Expected behaviour, fixed first from upstream (5123176d1f
// process/coordinator/process.go L862–864: `return nil`): a block type in the
// key list with no preprocessor ends the creation with no miniblocks, the
// earlier preprocessors' miniblocks withheld, no later preprocessor run, and —
// the change — no error.
func TestQualLanetCovCreateFromMeWithAMissingPreprocessor(t *testing.T) {
	ran := []block.Type{}
	preproc := func(kind block.Type) process.PreProcessor {
		return &preprocMocks.PreProcessorMock{CreateAndProcessMiniBlocksCalled: func(func() bool) (block.MiniBlockSlice, error) {
			ran = append(ran, kind)
			return block.MiniBlockSlice{{Type: kind, TxHashes: [][]byte{[]byte("h")}}}, nil
		}}
	}
	tc := &transactionCoordinator{
		gasHandler: &testscommon.GasHandlerStub{},
		preProcExecution: &preProcData{
			keysTxPreProcs: []block.Type{block.TxBlock, block.SmartContractResultBlock, block.RewardsBlock},
			txPreProcessors: map[block.Type]process.PreProcessor{
				block.TxBlock:      preproc(block.TxBlock),
				block.RewardsBlock: preproc(block.RewardsBlock),
			},
		},
	}
	miniBlocks, err := tc.CreateMbsAndProcessTransactionsFromMe(func() bool { return true }, []byte("randomness"))
	require.NoError(t, err)
	require.Nil(t, miniBlocks)
	require.Equal(t, []block.Type{block.TxBlock}, ran, "no preprocessor after the missing one runs")
}
