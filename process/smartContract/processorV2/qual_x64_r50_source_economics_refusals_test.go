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
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/process/mock"
	nativeAuth "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/testscommon/marshallerMock"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

type x64R50SourceEconomicFault struct {
	*x40V2SourceEconomicSpecimen
	leg                           uint64
	readErr, envelopeErr, markErr error
	marks                         int
}

func (o *x64R50SourceEconomicFault) NativeDirectFTSourceRetainedGas(*transaction.Transaction,
	*nativeAuth.NativeOriginalSourceAuthorization, *vmcommon.VMOutput) (uint64, error) {
	return o.leg, o.readErr
}
func (o *x64R50SourceEconomicFault) NativeDirectFTSourceEnvelope(tx *transaction.Transaction,
	auth *nativeAuth.NativeOriginalSourceAuthorization) ([]byte, error) {
	if o.envelopeErr != nil {
		return nil, o.envelopeErr
	}
	return o.x40V2SourceEconomicSpecimen.NativeDirectFTSourceEnvelope(tx, auth)
}
func (o *x64R50SourceEconomicFault) MarkNativeDirectFTSourceFeePaid(*transaction.Transaction,
	*nativeAuth.NativeOriginalSourceAuthorization, *vmcommon.VMOutput, uint64, []byte) error {
	o.marks++
	return o.markErr
}

func TestQualX64R50SourceFeeCannotConsumeUnfundedOrUnmarkedLeg(t *testing.T) {
	readFailure := errors.New("retained source leg unavailable")
	pendingFailure := vm.DRWAWorkPending(errors.New("synthetic source work pending"))
	envelopeFailure := errors.New("retained source envelope unavailable")
	nodeLocalReadFailure := vm.DRWALocalRecordFault("synthetic retained source read", readFailure)
	deterministicReadFailure := vm.ErrDRWADirectHolderRefused
	markFailure := errors.New("paid source record unavailable")
	markNodeLocal := vm.DRWALocalRecordFault("synthetic fee marker write", errors.New("local store unavailable"))
	markPending := vm.DRWAWorkPending(errors.New("synthetic fee marker pending"))
	hashFailure := errors.New("synthetic envelope hash unavailable")
	forwardFailure := errors.New("synthetic envelope forwarder unavailable")
	for _, tc := range []struct {
		name                                      string
		leg                                       uint64
		readErr, envelopeErr, markErr, forwardErr error
		readCause                                 error
		hashErr                                   error
		wrongPrepaid                              bool
		want                                      error
		wantClass                                 vm.DRWAErrorClass
		wantMarkClass                             vm.DRWAErrorClass
		markCalls                                 int
	}{
		{name: "node-local read failure", leg: 590, readErr: nodeLocalReadFailure, readCause: readFailure, want: vm.ErrDRWAExecution, wantClass: vm.DRWANodeLocal},
		{name: "deterministic read failure", leg: 590, readErr: deterministicReadFailure, readCause: deterministicReadFailure, want: deterministicReadFailure, wantClass: vm.DRWADeterministic},
		{name: "pending source work", leg: 590, readErr: pendingFailure, readCause: pendingFailure, want: vm.ErrDRWANativeWorkPending, wantClass: vm.DRWAPending},
		{name: "zero retained leg", want: vm.ErrDRWAExecution},
		{name: "partial residual gas refused", leg: 500, want: vm.ErrDRWAExecution},
		{name: "gross pre-work gas refused", leg: 1590, want: vm.ErrDRWAExecution},
		{name: "leg consumes all gas", leg: ^uint64(0), want: vm.ErrDRWAExecution},
		{name: "envelope read failure", leg: 590, envelopeErr: envelopeFailure, want: envelopeFailure},
		{name: "envelope hash failure", leg: 590, hashErr: hashFailure, want: vm.ErrDRWAExecution},
		{name: "mark failure", leg: 590, markErr: markFailure, want: markFailure, markCalls: 1},
		{name: "mark deterministic transition", leg: 590, markErr: drwa.ErrSourceReceiptInvalid, want: drwa.ErrSourceReceiptInvalid, markCalls: 1, wantMarkClass: vm.DRWADeterministic},
		{name: "mark node-local write", leg: 590, markErr: markNodeLocal, want: vm.ErrDRWAExecution, markCalls: 1, wantMarkClass: vm.DRWANodeLocal},
		{name: "mark pending write", leg: 590, markErr: markPending, want: vm.ErrDRWANativeWorkPending, markCalls: 1, wantMarkClass: vm.DRWAPending},
		{name: "forwarder failure", leg: 590, forwardErr: forwardFailure, want: vm.ErrDRWAExecution, markCalls: 1},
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
			output := &vmcommon.VMOutput{ReturnCode: vmcommon.Ok, GasRemaining: 590}
			if tc.wrongPrepaid {
				w.economics.EconomicsHandlerMock.ComputeTxFeeCalled = func(data.TransactionWithFeeHandler) *big.Int { return big.NewInt(0) }
			}
			owner := &x64R50SourceEconomicFault{x40V2SourceEconomicSpecimen: &x40V2SourceEconomicSpecimen{claudeAcceptOwner: w.owner},
				leg: tc.leg, readErr: tc.readErr, envelopeErr: tc.envelopeErr, markErr: tc.markErr}
			w.sc.drwaDirectHolderOwner = owner
			if tc.hashErr != nil {
				w.sc.marshalizer = &marshallerMock.MarshalizerStub{MarshalCalled: func(interface{}) ([]byte, error) { return nil, tc.hashErr }}
			}
			if tc.forwardErr != nil {
				w.sc.scrForwarder = &mock.IntermediateTransactionHandlerMock{AddIntermediateTransactionsCalled: func([]data.TransactionHandler, []byte) error { return tc.forwardErr }}
			}
			beforeFees, beforeForwarded := len(w.fees), len(w.forwarded)
			code, finishErr := w.sc.finishNativeDirectFTSource(tx, hash, input, output, auth, 0)
			require.ErrorIs(t, finishErr, tc.want)
			if tc.hashErr != nil {
				require.ErrorIs(t, finishErr, tc.hashErr)
			}
			if tc.readErr != nil {
				require.ErrorIs(t, finishErr, tc.readErr, "the source read error survives the V2 finish")
				require.ErrorIs(t, finishErr, tc.readCause, "the original source cause survives the V2 finish")
				require.Equal(t, tc.wantClass, vm.ClassOfDRWAError(finishErr))
			}
			if tc.markErr != nil {
				require.ErrorIs(t, finishErr, tc.markErr, "the fee marker class survives V2 finish")
				require.Equal(t, tc.wantMarkClass, vm.ClassOfDRWAError(finishErr))
			}
			require.Equal(t, vmcommon.ExecutionFailed, code)
			require.Equal(t, tc.markCalls, owner.marks)
			require.Len(t, w.fees, beforeFees, "a refused source leg cannot be charged as paid")
			require.Len(t, w.forwarded, beforeForwarded, "a refused source leg cannot be forwarded")
		})
	}
}
