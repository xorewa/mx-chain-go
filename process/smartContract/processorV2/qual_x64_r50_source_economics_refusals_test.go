package processorV2

import (
	"bytes"
	"errors"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	vmdata "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-go/process"
	nativeAuth "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

type x64R50SourceEconomicFault struct {
	*x40V2SourceEconomicSpecimen
	leg              uint64
	readErr, markErr error
	marks            int
}

func (o *x64R50SourceEconomicFault) NativeDirectFTSourceRetainedGas(*transaction.Transaction,
	*nativeAuth.NativeOriginalSourceAuthorization, *vmcommon.VMOutput) (uint64, error) {
	return o.leg, o.readErr
}
func (o *x64R50SourceEconomicFault) MarkNativeDirectFTSourceFeePaid(*transaction.Transaction,
	*nativeAuth.NativeOriginalSourceAuthorization, *vmcommon.VMOutput, uint64) error {
	o.marks++
	return o.markErr
}

func TestQualX64R50SourceFeeCannotConsumeUnfundedOrUnmarkedLeg(t *testing.T) {
	readFailure := errors.New("retained source leg unavailable")
	markFailure := errors.New("paid source record unavailable")
	for _, tc := range []struct {
		name             string
		leg              uint64
		readErr, markErr error
		wrongPrepaid     bool
		want             error
		markCalls        int
	}{
		{name: "read failure", leg: 590, readErr: readFailure, want: vm.ErrDRWAExecution},
		{name: "zero retained leg", want: vm.ErrDRWAExecution},
		{name: "leg consumes all gas", leg: ^uint64(0), want: vm.ErrDRWAExecution},
		{name: "mark failure", leg: 590, markErr: markFailure, want: markFailure, markCalls: 1},
		{name: "unfunded fee equation", leg: 590, wrongPrepaid: true, want: vm.ErrDRWAExecution},
	} {
		t.Run(tc.name, func(t *testing.T) {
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
			require.ErrorIs(t, err, process.ErrFailedTransaction)
			require.Len(t, w.owner.auths, 1)
			auth := w.owner.auths[0]
			require.NotNil(t, auth.NativeSourceAuthorization())
			hash := w.hash(tx)
			input := &vmcommon.ContractCallInput{Function: core.BuiltInFunctionESDTTransfer,
				VMInput: vmcommon.VMInput{CallType: vmdata.DirectCall, CurrentTxHash: bytes.Clone(hash)}}
			output := &vmcommon.VMOutput{ReturnCode: vmcommon.Ok, GasRemaining: 1590}
			if tc.wrongPrepaid {
				w.economics.EconomicsHandlerMock.ComputeTxFeeCalled = func(data.TransactionWithFeeHandler) *big.Int { return big.NewInt(0) }
			}
			owner := &x64R50SourceEconomicFault{x40V2SourceEconomicSpecimen: &x40V2SourceEconomicSpecimen{claudeAcceptOwner: w.owner},
				leg: tc.leg, readErr: tc.readErr, markErr: tc.markErr}
			w.sc.drwaDirectHolderOwner = owner
			beforeFees := len(w.fees)
			code, finishErr := w.sc.finishNativeDirectFTSource(tx, hash, input, output, auth, 0)
			require.ErrorIs(t, finishErr, tc.want)
			require.Equal(t, vmcommon.ExecutionFailed, code)
			require.Equal(t, tc.markCalls, owner.marks)
			require.Len(t, w.fees, beforeFees, "a refused source leg cannot be charged as paid")
		})
	}
}
