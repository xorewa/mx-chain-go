package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// THE RULE OF THE INITIAL SYNTHETIC QUALIFICATION - owner decision 79, answer
// 4: "Refuse, for initial synthetic qualification only". Not a permanent
// restriction: the approved documents are silent on who may submit these
// three operations, and this test pins the qualification's rule, to be
// changed with it.
//
// The admission withdrawal, the cancellation of an unused intent and the
// installation of a programme's authority sets each refuse a caller that is
// a smart-contract address, with the rule's own cause, and leave nothing
// behind; the same call from a plain address is accepted (control, run after
// the refused one in the same world). Every other part of the refused call is
// the accepted call's: only the caller differs.
func TestQualSP238InitialQualificationRefusesAContractCaller(t *testing.T) {
	contract := append(make([]byte, 8), bytes.Repeat([]byte{5}, 24)...)
	require.True(t, core.IsSmartContractAddress(contract))
	require.ErrorIs(t, initialQualificationCaller(contract), errInitialQualificationCaller)
	require.NoError(t, initialQualificationCaller(bytes.Repeat([]byte{7}, 32)))

	// Withdrawal and cancellation: inside the lease's own call of the
	// operation, first with the caller replaced, then unchanged.
	operation := func(w *sp238Withdrawal, name string) {
		run := w.w.candidate.operations.run[name]
		refused := false
		w.w.candidate.operations.run[name] = func(call LeaseOperationCall) (*vmcommon.VMOutput, error) {
			require.False(t, core.IsSmartContractAddress(call.Input.CallerAddr), "%s: the world's caller is a plain address", name)
			changed := call
			input := *call.Input
			input.CallerAddr = bytes.Clone(contract)
			changed.Input = &input
			output, err := run(changed)
			require.Nil(t, output, name)
			require.ErrorIs(t, err, ErrRegistrationIngress, name)
			require.ErrorIs(t, err, errInitialQualificationCaller, name)
			refused = true
			return run(call)
		}
		code, err := w.run()
		require.NoError(t, err, name)
		require.Equal(t, vmcommon.Ok, code, "%s: the plain caller, after the refused contract caller", name)
		require.True(t, refused, name)
	}
	withdrawal := sp238WithdrawalNew(t, 0, nil, nil)
	withdrawal.arm(3000000)
	operation(withdrawal, AdmissionWithdrawalFunctionName)
	require.NotEmpty(t, withdrawal.withdrawn())
	cancellation := sp238CancellationNew(t, 0, nil, nil)
	cancellation.armCancellation(3000000)
	operation(cancellation, IntentCancellationFunctionName)
	require.Equal(t, "CANCELLED", cancellation.status())

	// The installation, as the driver operation of the ESDT contract.
	w := sp238InstallationNew(t)
	args := sp238DriversNew(t).drivers.args
	args.Installation = w.owner
	drivers, err := NewRegistrationDrivers(args)
	require.NoError(t, err)
	proofs := qualRecordFrame(w.proof(0), w.proof(1))
	w.refused("a smart-contract caller", func() (uint64, error) {
		input := sp238Call(ProgrammeAuthorityInstallFunctionName, w.token, proofs)
		input.CallerAddr = bytes.Clone(contract)
		output, remaining, driveErr := drivers.Drive(input, 1500)
		require.Nil(t, output)
		require.ErrorIs(t, driveErr, ErrRegistrationDriver)
		require.ErrorIs(t, driveErr, errInitialQualificationCaller)
		return remaining, ErrProgrammeAuthorityInstallation
	})
	plain := sp238Call(ProgrammeAuthorityInstallFunctionName, w.token, proofs)
	require.False(t, core.IsSmartContractAddress(plain.CallerAddr))
	output, _, err := drivers.Drive(plain, 1500)
	require.NoError(t, err, "control: the plain caller installs")
	require.Equal(t, vmcommon.Ok, output.ReturnCode)
	_, hashes, _, err := w.installed()
	require.NoError(t, err)
	require.Len(t, hashes, 2)
}
