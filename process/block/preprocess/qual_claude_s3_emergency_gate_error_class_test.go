package preprocess

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/vm"
)

// Sweep S3 (test only): the composition half of the emergency-gate P0. A
// readiness gate that answers (selected, not ready, error) - the answer both
// installed gates give a result they select by name and then fail to
// authenticate (process/drwa emergencySCRReadiness.Ready L50-62,
// emergencyCallbackReadiness.Ready L30-55) - makes the SCR preprocessor
// return vm.ErrDRWAExecution in the proposer's selection, in miniblock
// processing and in block processing: the Supernova abort class. The
// result is never executed.
type qualClaudeS3NameFirstGate struct{}

var errQualClaudeS3NotNative = errors.New("TEST ONLY: selected by name, not the native result")

func (*qualClaudeS3NameFirstGate) IsInterfaceNil() bool { return false }
func (*qualClaudeS3NameFirstGate) Ready(result *smartContractResult.SmartContractResult) (bool, bool, error) {
	if !bytes.Equal(result.Data, []byte("z-first")) {
		return false, false, nil
	}
	return true, false, errQualClaudeS3NotNative
}

func TestQualClaudeS3EmergencyGateErrorIsTheAbortClassInEveryRoute(t *testing.T) {
	args, mb, entries := qualDRWASCRReceiverArgs(t)
	args.EmergencyReady = &qualClaudeS3NameFirstGate{}
	executed := 0
	args.ScrProcessor = &testscommon.TxProcessorMock{ProcessSmartContractResultCalled: func(*smartContractResult.SmartContractResult) (vmcommon.ReturnCode, error) {
		executed++
		return vmcommon.Ok, nil
	}}
	receiver, err := NewSmartContractResultPreprocessor(args)
	require.NoError(t, err)
	incoming := make([]data.TransactionHandler, 0, len(mb.TxHashes))
	for _, hash := range mb.TxHashes {
		incoming = append(incoming, entries[string(hash)].(*smartContractResult.SmartContractResult))
	}
	_, err = receiver.EmergencyPendingForProposal(incoming)
	require.ErrorIs(t, err, vm.ErrDRWAExecution, "proposal selection")
	_, _, _, err = receiver.ProcessMiniBlock(mb, haveTimeTrue, haveAdditionalTimeFalse,
		false, true, -1, &testscommon.PreProcessorExecutionInfoHandlerMock{}, process.GasProcessingPolicy{})
	require.ErrorIs(t, err, vm.ErrDRWAExecution, "miniblock processing")
	for _, hash := range mb.TxHashes {
		receiver.scrForBlock.AddTransaction(hash, entries[string(hash)].(*smartContractResult.SmartContractResult), mb.SenderShardID, mb.ReceiverShardID)
	}
	hash, err := core.CalculateHash(args.Marshalizer, args.Hasher, mb)
	require.NoError(t, err)
	header := &block.Header{MiniBlockHeaders: []block.MiniBlockHeader{{Hash: hash, TxCount: 3}}}
	err = receiver.ProcessBlockTransactions(header, &block.Body{MiniBlocks: []*block.MiniBlock{mb}}, haveTimeTrue)
	require.ErrorIs(t, err, vm.ErrDRWAExecution, "block processing")
	require.Zero(t, executed, "the selected result is never executed")
}
