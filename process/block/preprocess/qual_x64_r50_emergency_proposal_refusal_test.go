package preprocess

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

type x64R50Readiness struct {
	err   error
	calls int
}

func TestQualX64R50BlockResultProofFailurePreservesPendingGas(t *testing.T) {
	args, miniBlock, entries := qualDRWASCRReceiverArgs(t)
	failure := errors.New("native result proof unavailable")
	gate := &x64R50Readiness{err: failure}
	args.EmergencyReady = gate
	receiver, err := NewSmartContractResultPreprocessor(args)
	require.NoError(t, err)
	for _, hash := range miniBlock.TxHashes {
		receiver.scrForBlock.AddTransaction(hash, entries[string(hash)].(*smartContractResult.SmartContractResult),
			miniBlock.SenderShardID, miniBlock.ReceiverShardID)
	}
	mbHash, err := core.CalculateHash(args.Marshalizer, args.Hasher, miniBlock)
	require.NoError(t, err)
	header := &block.Header{MiniBlockHeaders: []block.MiniBlockHeader{{Hash: mbHash, TxCount: uint32(len(miniBlock.TxHashes))}}}
	err = receiver.ProcessBlockTransactions(header, &block.Body{MiniBlocks: []*block.MiniBlock{miniBlock}}, haveTimeTrue)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.ErrorIs(t, err, failure)
	require.Equal(t, 1, gate.calls, "the first unproved carrier stops the entire miniblock")
}

func (r *x64R50Readiness) Ready(*smartContractResult.SmartContractResult) (bool, bool, error) {
	r.calls++
	return true, false, r.err
}
func (r *x64R50Readiness) IsInterfaceNil() bool { return r == nil }

func TestQualX64R50ProposalRefusesMalformedOrUnprovedResult(t *testing.T) {
	var absent *smartContractResults
	pendingAbsent, errAbsent := absent.EmergencyPendingForProposal(nil)
	require.NoError(t, errAbsent)
	require.False(t, pendingAbsent)

	failure := errors.New("proof unavailable")
	r := &x64R50Readiness{err: failure}
	scr := &smartContractResults{emergencyReady: r}
	pending, err := scr.EmergencyPendingForProposal([]data.TransactionHandler{&transaction.Transaction{}})
	require.False(t, pending)
	require.ErrorIs(t, err, process.ErrWrongTypeAssertion)
	require.Zero(t, r.calls)

	pending, err = scr.EmergencyPendingForProposal([]data.TransactionHandler{&smartContractResult.SmartContractResult{}})
	require.False(t, pending)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.ErrorIs(t, err, failure)
	require.Equal(t, 1, r.calls)

	r.err = nil
	pending, err = scr.EmergencyPendingForProposal([]data.TransactionHandler{&smartContractResult.SmartContractResult{}})
	require.NoError(t, err)
	require.True(t, pending)
	require.Equal(t, 2, r.calls)
}
