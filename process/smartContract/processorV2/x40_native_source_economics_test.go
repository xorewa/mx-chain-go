package processorV2

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	vmdata "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-go/process"
	nativeAuth "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// The synthetic owner supplies a retained-leg observation to exercise V2's
// actual fee and refund publications. The real protected source writer is
// exercised in process/drwa; this test does not establish a full route.
type x40V2SourceEconomicSpecimen struct {
	*claudeAcceptOwner
	marks    int
	lastLeg  uint64
	lastHash []byte
}

func (o *x40V2SourceEconomicSpecimen) NativeDirectFTSourceRetainedGas(*transaction.Transaction,
	*nativeAuth.NativeOriginalSourceAuthorization, *vmcommon.VMOutput) (uint64, error) {
	return 590, nil
}

func (o *x40V2SourceEconomicSpecimen) NativeDirectFTSourceEnvelope(_ *transaction.Transaction,
	_ *nativeAuth.NativeOriginalSourceAuthorization) ([]byte, error) {
	return []byte("synthetic-envelope"), nil
}

func (o *x40V2SourceEconomicSpecimen) MarkNativeDirectFTSourceFeePaid(_ *transaction.Transaction,
	_ *nativeAuth.NativeOriginalSourceAuthorization, _ *vmcommon.VMOutput, leg uint64, hash []byte) error {
	o.marks++
	o.lastLeg = leg
	o.lastHash = bytes.Clone(hash)
	return nil
}

func TestC2JNativeV2SourceRetainsFundedLegWithoutRefund(t *testing.T) {
	w := claudeAcceptNewWorld(t)
	tx := w.signed(0)
	remote := bytes.Repeat([]byte{0x71}, len(tx.RcvAddr))
	for w.coord.ComputeId(remote) == w.coord.SelfId() {
		remote[len(remote)-1]++
	}
	tx.RcvAddr = remote
	signing, err := tx.GetDataForSigning(w.source.Converter, w.source.SignMarshalizer, w.source.TxSignHasher)
	require.NoError(t, err)
	tx.Signature, err = w.source.Signer.Sign(w.key, signing)
	require.NoError(t, err)
	w.owner.selectValue = true
	w.owner.value = func(*transaction.Transaction, *nativeAuth.LeaseOriginalAuthentication,
		*vmcommon.ContractCallInput) (*vmcommon.VMOutput, error) {
		return nil, vm.ErrDRWADirectHolderRefused
	}
	_, err = w.txProc.ProcessTransaction(tx)
	require.ErrorIs(t, err, process.ErrFailedTransaction, "the synthetic capture refuses the remote original")
	require.Len(t, w.owner.auths, 1)
	auth := w.owner.auths[0]
	require.NotNil(t, auth.NativeSourceAuthorization())
	require.True(t, auth.NativeSourceAuthorization().MatchesOriginal(tx, w.coord.SelfId()))
	hash := w.hash(tx)
	beforeFees, beforeForwarded := len(w.fees), len(w.forwarded)
	specimen := &x40V2SourceEconomicSpecimen{claudeAcceptOwner: w.owner}
	w.sc.drwaDirectHolderOwner = specimen
	input := &vmcommon.ContractCallInput{Function: core.BuiltInFunctionESDTTransfer,
		VMInput: vmcommon.VMInput{CallType: vmdata.DirectCall, CurrentTxHash: bytes.Clone(hash)}}
	output := &vmcommon.VMOutput{ReturnCode: vmcommon.Ok, GasRemaining: 590}
	code, err := w.sc.finishNativeDirectFTSource(tx, hash, input, output, auth, 0)
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)
	require.Equal(t, 1, specimen.marks)
	require.EqualValues(t, 590, specimen.lastLeg)
	require.Len(t, w.fees, beforeFees+1)
	want := new(big.Int).SetUint64((tx.GasLimit - 590) * tx.GasPrice)
	require.Equal(t, want, w.fees[beforeFees])
	require.Len(t, w.forwarded, beforeForwarded+1, "the retained leg travels in one envelope result")
	result := w.forwarded[beforeForwarded].(*smartContractResult.SmartContractResult)
	require.NoError(t, result.CheckIntegrity())
	require.Equal(t, tx.SndAddr, result.SndAddr)
	require.Equal(t, tx.RcvAddr, result.RcvAddr)
	require.EqualValues(t, output.GasRemaining, result.GasLimit, "all source residual gas travels")
	resultHash, err := core.CalculateHash(w.sc.marshalizer, w.sc.hasher, result)
	require.NoError(t, err)
	require.Equal(t, resultHash, specimen.lastHash, "the fee-paid receipt binds the forwarded result")

	before := specimen.marks
	input.GasLocked = 1
	code, err = w.sc.finishNativeDirectFTSource(tx, hash, input, output, auth, 0)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.Equal(t, vmcommon.ExecutionFailed, code)
	require.Equal(t, before, specimen.marks)
	require.Len(t, w.fees, beforeFees+1)
}
