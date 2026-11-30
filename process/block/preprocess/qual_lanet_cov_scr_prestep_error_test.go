package preprocess

import (
	"fmt"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/vm"
)

// Lane T coverage (Contract §6), round 2, item 1: smartContractResults
// .ProcessMiniBlock L635–637 on 11a2f259ab (added by 37c8f2203a, T41 P-05
// DS02-M7).
//
// The check after the loop takes a DRWA execution error that ended the loop by
// `break`: from the gas computation (L591–602) or the balance read (L611–614).
// The in-loop check (L621–623) takes one from the SCR processor. No production
// producer reaches the break steps: the gas handler (gasComputation) and the
// accounts adapter do not return vm.ErrDRWAExecution (its only producers are
// the DRWA processors, the VM and the block processors listed in the coverage
// record). So with the node's own owners the statements are not reached; the
// guard is shown here as the consumer contract with an injected gas-handler
// error, the same shape as TestQualDRWAIncomingPreprocessorError.
//
// Expected behaviour, fixed first from the in-loop rule it mirrors (L621–623)
// and DS02-M7: a DRWA execution error from any step of the loop is returned as
// it is, with no tentative progress (the resume index unchanged), no ordinary
// revert, no processed hashes, and no further SCR executed. An ordinary error
// from the same step keeps upstream behaviour (L638–640).
func TestQualLanetCovSCRMiniBlockReturnsADRWAErrorFromAPreStep(t *testing.T) {
	for _, shape := range []string{"marker", "wrapped", "ordinary"} {
		t.Run(shape, func(t *testing.T) {
			failure := vm.ErrDRWAExecution
			switch shape {
			case "wrapped":
				failure = fmt.Errorf("lanet-cov gas context: %w", vm.ErrDRWAExecution)
			case "ordinary":
				failure = process.ErrMaxGasLimitPerOneTxInReceiverShardIsReached
			}
			args, mb, _ := qualDRWASCRReceiverArgs(t)
			gasCalls, executed := 0, 0
			args.GasHandler = &testscommon.GasHandlerStub{ComputeGasProvidedByTxCalled: func(uint32, uint32, data.TransactionHandler) (uint64, uint64, error) {
				gasCalls++
				if gasCalls == 2 {
					return 0, 0, failure
				}
				return 0, 0, nil
			}}
			args.ScrProcessor = &testscommon.TxProcessorMock{ProcessSmartContractResultCalled: func(*smartContractResult.SmartContractResult) (vmcommon.ReturnCode, error) {
				executed++
				return vmcommon.Ok, nil
			}}
			receiver, err := NewSmartContractResultPreprocessor(args)
			require.NoError(t, err)
			info := &testscommon.PreProcessorExecutionInfoHandlerMock{}
			processed, last, revert, err := receiver.ProcessMiniBlock(mb, haveTimeTrue, haveAdditionalTimeFalse, false, false, -1, info, process.GasProcessingPolicy{})
			require.Same(t, failure, err)
			require.Equal(t, 2, gasCalls)
			require.Equal(t, 1, executed, "the SCR after the failed step is not executed")
			if shape == "ordinary" {
				// Upstream: the processed prefix, its index and a revert request.
				require.Len(t, processed, 1)
				require.Equal(t, 0, last)
				require.True(t, revert)
				return
			}
			require.ErrorIs(t, err, vm.ErrDRWAExecution)
			require.Nil(t, processed, "no processed hashes after a DRWA execution error")
			require.Equal(t, -1, last, "no tentative progress")
			require.False(t, revert, "whole candidate recovery belongs to the outer owner")
		})
	}
}
