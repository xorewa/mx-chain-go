package preprocess

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// BLOCKABORT L1 with a TEST ONLY producer: a regulated value result the
// destination has no owner for (the processor answers
// vm.ErrDRWAValueCarrierPending, as NativeDirectHolderOwner.CheckIncomingValueSCR
// does) leaves its miniblock unprocessed with an ordinary error, so the
// coordinator skips that sender's miniblocks for this block and keeps
// creating it; vm.ErrDRWAExecution in its place aborts the whole block.
func TestQualBlockAbortPendingValueResultDoesNotAbortTheBlock(t *testing.T) {
	for _, c := range []struct {
		name  string
		err   error
		fatal bool
	}{
		{"pending value result", vm.ErrDRWAValueCarrierPending, false},
		{"DRWA execution fault", vm.ErrDRWAExecution, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			args, mb, entries := qualDRWASCRReceiverArgs(t)
			executed := 0
			args.ScrProcessor = &testscommon.TxProcessorMock{ProcessSmartContractResultCalled: func(result *smartContractResult.SmartContractResult) (vmcommon.ReturnCode, error) {
				if bytes.Equal(result.Data, []byte("z-first")) {
					return vmcommon.ExecutionFailed, c.err
				}
				executed++
				return vmcommon.Ok, nil
			}}
			receiver, err := NewSmartContractResultPreprocessor(args)
			require.NoError(t, err)
			_ = entries
			processed, last, revert, err := receiver.ProcessMiniBlock(mb, haveTimeTrue, haveAdditionalTimeFalse,
				false, false, -1, &testscommon.PreProcessorExecutionInfoHandlerMock{}, process.GasProcessingPolicy{})
			require.ErrorIs(t, err, c.err)
			require.Equal(t, c.fatal, errors.Is(err, vm.ErrDRWAExecution))
			require.Equal(t, -1, last)
			require.Zero(t, executed, "nothing after the pending result runs in this block")
			if !c.fatal {
				require.True(t, revert, "the miniblock is reverted and retried later, the block goes on")
				require.Empty(t, processed)
			}
		})
	}
}
