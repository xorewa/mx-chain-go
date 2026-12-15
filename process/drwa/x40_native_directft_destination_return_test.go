package drwa

import (
	"bytes"
	"errors"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	vmdata "github.com/multiversx/mx-chain-core-go/data/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// SYNTHETIC — this test supplies a shaped rolled-back native failure. It
// qualifies the exclusive return owner and its actual source/funding reads;
// it does not claim the source result has been imported or credited.
func TestC2JNativeDirectFTDestinationReturn(t *testing.T) {
	r := newX25RecipientSettlement(t)
	resources, err := NewNativeDirectFTRecipientResources(ArgsNativeDirectFTRecipientResources{
		Setup: r.owner.args.Setup, Funding: r.owner.args.ValueFunding, Source: r.owner.args.Source,
		DataBytes: 1024, BaselineBytes: 256})
	require.NoError(t, err)
	r.owner.args.RecipientResources = resources
	hash := r.canonical.txHash
	output := &vmcommon.VMOutput{ReturnCode: vmcommon.UserError, ReturnMessage: "synthetic native denial"}
	failure := &NativeDirectFTDestinationFailure{originalHash: bytes.Clone(hash), output: output,
		cause: errors.New("synthetic native denial")}
	root, journal := qualSP224State(t, r.db)
	baseCalls, published := 0, 0
	baseline := func(out *vmcommon.VMOutput, gas uint64) (*smartContractResult.SmartContractResult, error) {
		baseCalls++
		require.Same(t, output, out)
		require.EqualValues(t, 290, gas)
		return &smartContractResult.SmartContractResult{Nonce: r.tx.Nonce, Value: big.NewInt(0),
			SndAddr: bytes.Clone(r.tx.RcvAddr), RcvAddr: bytes.Clone(r.tx.SndAddr),
			PrevTxHash: bytes.Clone(hash), OriginalTxHash: bytes.Clone(hash),
			GasPrice: r.tx.GasPrice, GasLimit: gas, CallType: vmdata.DirectCall,
			ReturnMessage: []byte(out.ReturnMessage), Data: []byte("ESDTTransfer@746f6b656e@04@757365724572726f72")}, nil
	}
	publish := func(out *vmcommon.VMOutput, result *smartContractResult.SmartContractResult,
		gas uint64, epoch uint32) error {
		published++
		require.Same(t, output, out)
		require.EqualValues(t, 300, gas)
		require.Equal(t, r.canonical.s.Epoch, epoch)
		terminal, err := decodeDirectFTTerminal(r.owner.args.Setup.codec, result.Data,
			directFTTerminalLimits{dataBytes: 1024, baselineBytes: 256})
		require.NoError(t, err)
		require.Equal(t, directFTRefundResult, terminal.kind)
		require.Equal(t, r.tx.SndAddr, terminal.refundTo)
		return nil
	}
	require.NoError(t, r.owner.ExecuteDestinationReturn(r.tx, hash, r.input, 590, failure, baseline, publish))
	require.Equal(t, 1, baseCalls)
	require.Equal(t, 1, published)
	rootAfter, journalAfter := qualSP224State(t, r.db)
	require.Equal(t, root, rootAfter, "the return owner may only publish a result")
	require.Equal(t, journal, journalAfter)
	require.Error(t, r.owner.ExecuteDestinationReturn(r.tx, hash, r.input, 590, failure, baseline, publish),
		"the rolled-back failure is single-use")
}

func TestC2JNativeRecipientDeniedOriginalRollsBackBeforeReturn(t *testing.T) {
	r := newX25RecipientSettlement(t)
	r.route.recipientErr = ErrNativeRecipientDenied
	before, journal := qualSP224State(t, r.db)
	output, err := r.owner.ExecuteDestinationSettlement(r.tx, r.canonical.txHash, r.input, 590,
		func(*vmcommon.VMOutput, uint64) (*smartContractResult.SmartContractResult, error) {
			t.Fatal("a denied recipient must not build a success result")
			return nil, nil
		}, func(*vmcommon.VMOutput, *smartContractResult.SmartContractResult, uint64, uint32) error {
			t.Fatal("a denied recipient must not publish a success result")
			return nil
		})
	require.Nil(t, output)
	var denied *NativeDirectFTDestinationFailure
	require.ErrorAs(t, err, &denied)
	require.Equal(t, vmcommon.UserError, denied.ReturnCode())
	after, afterJournal := qualSP224State(t, r.db)
	require.Equal(t, before, after)
	require.Equal(t, journal, afterJournal)

	missing := newX25RecipientSettlement(t)
	missing.route.recipientErr = errClaudeCovRouteRefused
	_, err = missing.owner.ExecuteDestinationSettlement(missing.tx, missing.canonical.txHash, missing.input, 590,
		func(*vmcommon.VMOutput, uint64) (*smartContractResult.SmartContractResult, error) { return nil, nil },
		func(*vmcommon.VMOutput, *smartContractResult.SmartContractResult, uint64, uint32) error { return nil })
	require.Error(t, err)
	require.NotErrorIs(t, err, ErrNativeRecipientDenied)
	require.False(t, errors.As(err, &denied), "unavailable policy evidence must not mint a return")
}
