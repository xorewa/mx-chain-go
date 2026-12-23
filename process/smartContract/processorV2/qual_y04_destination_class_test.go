package processorV2

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

type y04DestinationReturnClassOwner struct {
	*x40V2ReturnSpecimen
	cause   error
	returns int
}

func (o *y04DestinationReturnClassOwner) ExecuteDestinationReturn(_ *transaction.Transaction, _ []byte,
	_ *vmcommon.ContractCallInput, _ uint64, _ error,
	_ func(*vmcommon.VMOutput, uint64) (*smartContractResult.SmartContractResult, error),
	_ func(*vmcommon.VMOutput, *smartContractResult.SmartContractResult, uint64, uint32) error) error {
	o.returns++
	return o.cause
}

// The real destination application supplies the history class. V2 must
// neither publish a return nor convert that class into a node stop.
func TestY04DestinationHistoryClassAtFirstV2Consumer(t *testing.T) {
	for _, tc := range []struct {
		name  string
		cause error
		class vm.DRWAErrorClass
	}{
		{name: "authenticated history mismatch", cause: drwa.ErrFinalityImport, class: vm.DRWADeterministic},
		{name: "canonical history pending", cause: vm.DRWAWorkPending(drwa.ErrFinalityImport), class: vm.DRWAPending},
		{name: "local history read unavailable", cause: vm.DRWALocalRecordFault("test local native read", drwa.ErrFinalityImport), class: vm.DRWANodeLocal},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w, tx, hash, reserved := claudeAcceptDestinationWorld(t)
			root, err := w.db.RootHash()
			require.NoError(t, err)
			journal := w.db.JournalLen()
			code, err := w.sc.executeNativeDestinationSettlement(r24UnavailableSettlement{refusal: tc.cause}, tx, hash, nil, reserved)
			require.Equal(t, vmcommon.ExecutionFailed, code)
			require.ErrorIs(t, err, drwa.ErrFinalityImport)
			require.Equal(t, tc.class, vm.ClassOfDRWAError(err))
			if tc.class == vm.DRWADeterministic {
				require.False(t, errors.Is(err, vm.ErrDRWAExecution))
			} else {
				require.ErrorIs(t, err, vm.ErrDRWAExecution)
			}
			require.Empty(t, w.forwarded)
			require.Empty(t, w.fees)
			after, err := w.db.RootHash()
			require.NoError(t, err)
			require.Equal(t, root, after)
			require.Equal(t, journal, w.db.JournalLen())
		})
	}
}

func TestY04DestinationReturnHistoryClassAtFirstV2Consumer(t *testing.T) {
	for _, tc := range []struct {
		name  string
		cause error
		class vm.DRWAErrorClass
	}{
		{name: "authenticated history mismatch", cause: drwa.ErrFinalityImport, class: vm.DRWADeterministic},
		{name: "canonical history pending", cause: vm.DRWAWorkPending(drwa.ErrFinalityImport), class: vm.DRWAPending},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w, tx, hash, reserved := claudeAcceptDestinationWorld(t)
			root, err := w.db.RootHash()
			require.NoError(t, err)
			journal := w.db.JournalLen()
			owner := &y04DestinationReturnClassOwner{x40V2ReturnSpecimen: &x40V2ReturnSpecimen{}, cause: tc.cause}
			code, err := w.sc.executeNativeDestinationSettlement(owner, tx, hash, nil, reserved)
			require.Equal(t, vmcommon.ExecutionFailed, code)
			require.Equal(t, 1, owner.returns)
			require.ErrorIs(t, err, drwa.ErrFinalityImport)
			require.Equal(t, tc.class, vm.ClassOfDRWAError(err))
			if tc.class == vm.DRWADeterministic {
				require.NotErrorIs(t, err, vm.ErrDRWAExecution)
			} else {
				require.ErrorIs(t, err, vm.ErrDRWANativeWorkPending)
			}
			require.Empty(t, w.forwarded)
			require.Empty(t, w.fees)
			after, err := w.db.RootHash()
			require.NoError(t, err)
			require.Equal(t, root, after)
			require.Equal(t, journal, w.db.JournalLen())
		})
	}
}
