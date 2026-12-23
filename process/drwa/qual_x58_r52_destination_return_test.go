package drwa

import (
	"bytes"
	"errors"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	vmdata "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Every case starts with the same synthetic original and a fresh one-use
// failure token. A refused return must not publish or change the native state.
func TestX58R52DestinationReturnRefusals(t *testing.T) {
	for _, tc := range []struct {
		name                 string
		change               func(*testing.T, *x25RecipientSettlement, *NativeDirectFTDestinationFailure)
		baselineErr          bool
		badBaseline          bool
		publicationErr       bool
		deterministicHistory bool
		pendingHistory       bool
		wantBaseline         int
		wantPublish          int
	}{
		{name: "original changed", change: func(_ *testing.T, r *x25RecipientSettlement, _ *NativeDirectFTDestinationFailure) {
			r.input.CallerAddr = []byte("TEST-ONLY foreign caller")
		}},
		{name: "authenticated source digest mismatch on retry", deterministicHistory: true,
			change: func(_ *testing.T, r *x25RecipientSettlement, _ *NativeDirectFTDestinationFailure) {
				r.carrier.payload = r.canonical.f.hash([]byte("TEST-ONLY different authenticated digest"))
			}},
		{name: "canonical history pending on retry", pendingHistory: true,
			change: func(_ *testing.T, r *x25RecipientSettlement, _ *NativeDirectFTDestinationFailure) {
				r.carrier.err = vm.DRWAWorkPending(ErrFinalityImport)
			}},
		{name: "refund bound short", wantBaseline: 1, change: func(t *testing.T, r *x25RecipientSettlement, _ *NativeDirectFTDestinationFailure) {
			resources, err := NewNativeDirectFTRecipientResources(ArgsNativeDirectFTRecipientResources{
				Setup: r.owner.args.Setup, Funding: r.owner.args.ValueFunding, Source: r.owner.args.Source,
				DataBytes: 1, BaselineBytes: 1})
			require.NoError(t, err)
			r.owner.args.RecipientResources = resources
		}},
		{name: "baseline builder refuses", baselineErr: true, wantBaseline: 1},
		{name: "baseline result malformed", badBaseline: true, wantBaseline: 1},
		{name: "publication refuses", publicationErr: true, wantBaseline: 1, wantPublish: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newX25RecipientSettlement(t)
			resources, err := NewNativeDirectFTRecipientResources(ArgsNativeDirectFTRecipientResources{
				Setup: r.owner.args.Setup, Funding: r.owner.args.ValueFunding, Source: r.owner.args.Source,
				DataBytes: 1024, BaselineBytes: 256})
			require.NoError(t, err)
			r.owner.args.RecipientResources = resources
			hash := r.canonical.txHash
			output := &vmcommon.VMOutput{ReturnCode: vmcommon.UserError, ReturnMessage: "TEST-ONLY native denial"}
			failure := &NativeDirectFTDestinationFailure{originalHash: bytes.Clone(hash), output: output,
				cause: errors.New("TEST-ONLY native denial")}
			if tc.change != nil {
				tc.change(t, r, failure)
			}
			before, journal := qualSP224State(t, r.db)
			baselineCalls, publishCalls := 0, 0
			refused := errors.New("TEST-ONLY result collaborator refusal")
			baseline := func(_ *vmcommon.VMOutput, gas uint64) (*smartContractResult.SmartContractResult, error) {
				baselineCalls++
				if tc.baselineErr {
					return nil, refused
				}
				result := &smartContractResult.SmartContractResult{Nonce: r.tx.Nonce, Value: big.NewInt(0),
					SndAddr: bytes.Clone(r.tx.RcvAddr), RcvAddr: bytes.Clone(r.tx.SndAddr),
					PrevTxHash: bytes.Clone(hash), OriginalTxHash: bytes.Clone(hash),
					GasPrice: r.tx.GasPrice, GasLimit: gas, CallType: vmdata.DirectCall,
					ReturnMessage: []byte(output.ReturnMessage), Data: []byte("ESDTTransfer@746f6b656e@04@757365724572726f72")}
				if tc.badBaseline {
					result.OriginalTxHash = []byte("TEST-ONLY foreign original")
				}
				return result, nil
			}
			publish := func(*vmcommon.VMOutput, *smartContractResult.SmartContractResult, uint64, uint32) error {
				publishCalls++
				if tc.publicationErr {
					return refused
				}
				return nil
			}
			err = r.owner.ExecuteDestinationReturn(r.tx, hash, r.input, 590, failure, baseline, publish)
			require.Error(t, err)
			if tc.deterministicHistory {
				require.ErrorIs(t, err, ErrFinalityImport)
				require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
				require.NotErrorIs(t, err, vm.ErrDRWAExecution)
			}
			if tc.pendingHistory {
				require.ErrorIs(t, err, ErrFinalityImport)
				require.ErrorIs(t, err, vm.ErrDRWANativeWorkPending)
				require.Equal(t, vm.DRWAPending, vm.ClassOfDRWAError(err))
			}
			require.Equal(t, tc.wantBaseline, baselineCalls)
			require.Equal(t, tc.wantPublish, publishCalls)
			after, afterJournal := qualSP224State(t, r.db)
			require.Equal(t, before, after)
			require.Equal(t, journal, afterJournal)
		})
	}
}
