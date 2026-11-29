package drwa

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/vm"
)

// SP2-38: the two registration points through which the owners of other
// carrier functions (bootstrap state, lifecycle seal, setup phase) reach the
// ESDT system contract's driver calls and callbacks: once per name, on the
// open candidate and on every later one, beside the registration's own
// drivers and its registry acknowledgement, which keep their names.
func TestQualSP238DriverOperationsAndCarrierOutcomesOfOtherOwners(t *testing.T) {
	f := qualSP225NewMeta(t, true)
	f.owner.coordinator = &testscommon.ShardsCoordinatorMock{NoShards: 3, CurrentShard: core.MetachainShardId}
	refusal := errors.New("refused by its owner")
	var drove, read []string
	drive := func(input *vmcommon.ContractCallInput, available uint64) (*vmcommon.VMOutput, uint64, error) {
		drove = append(drove, input.Function)
		if len(input.Arguments) != 0 {
			return nil, 0, refusal
		}
		return &vmcommon.VMOutput{ReturnCode: vmcommon.Ok}, available - 7, nil
	}
	outcome := func(name string) CarrierOutcomeReader {
		return func(input *vmcommon.ContractCallInput) (uint64, error) {
			read = append(read, name)
			if len(input.Arguments) < 3 {
				return 0, refusal
			}
			return 11, nil
		}
	}

	// Before any registration the candidate offers nothing.
	candidate := f.owner.current
	require.False(t, candidate.IsDRWARegistrationDriver("DRWAReplicateBootstrapState"))
	_, _, err := candidate.DriveDRWARegistration(f.user, sp238Call("DRWAReplicateBootstrapState"), 100)
	require.ErrorIs(t, err, errInvalidMetaContext)

	// Registration: what a name may be, and once.
	for label, function := range map[string]string{
		"no DRWA prefix":          "ReplicateBootstrapState",
		"empty":                   "",
		"a registration driver":   RegistrationReadinessFunctionName,
		"another one":             ProgrammeAuthorityInstallFunctionName,
		"a lease-bound function":  vm.DRWAActivationFunction,
		"the registration itself": vm.DRWARegistrationFunction,
		"the intent's function":   vm.DRWABootstrapIntentFunction,
		"the withdrawal":          vm.DRWAAdmissionWithdrawalFunction,
		"the intent cancellation": vm.DRWAIntentCancellationFunction,
	} {
		require.ErrorIs(t, f.owner.SetDriverOperation(function, drive), ErrInvalidRegistryRegistration, label)
	}
	require.ErrorIs(t, f.owner.SetDriverOperation("DRWAReplicateBootstrapState", nil), ErrInvalidRegistryRegistration)
	require.NoError(t, f.owner.SetDriverOperation("DRWAReplicateBootstrapState", drive))
	require.ErrorIs(t, f.owner.SetDriverOperation("DRWAReplicateBootstrapState", drive), ErrInvalidRegistryRegistration, "once")
	require.NoError(t, f.owner.SetDriverOperation("DRWAAcknowledgePhase", drive))

	for label, carrier := range map[string]string{
		"the registry delta":     RegistryDeltaFunctionName,
		"no carrier of the node": "DRWASomethingElse",
		"empty":                  "",
		"a driver's name":        "DRWAReplicateBootstrapState",
	} {
		require.ErrorIs(t, f.owner.SetCarrierOutcome(carrier, outcome(carrier)), ErrInvalidRegistryRegistration, label)
	}
	require.ErrorIs(t, f.owner.SetCarrierOutcome(BootstrapStateFunctionName, nil), ErrInvalidRegistryRegistration)
	for _, carrier := range []string{BootstrapStateFunctionName, LifecycleSealFunctionName, SetupPhaseFunctionName, AdminEffectFunctionName} {
		require.NoError(t, f.owner.SetCarrierOutcome(carrier, outcome(carrier)))
		require.ErrorIs(t, f.owner.SetCarrierOutcome(carrier, outcome(carrier)), ErrInvalidRegistryRegistration, "once")
	}

	check := func(candidate *registrationCandidate, label string) {
		drove, read = nil, nil
		require.True(t, candidate.IsDRWARegistrationDriver("DRWAReplicateBootstrapState"), label)
		require.True(t, candidate.IsDRWARegistrationDriver("DRWAAcknowledgePhase"), label)
		require.False(t, candidate.IsDRWARegistrationDriver("DRWARedriveBootstrapState"), label+": not registered")
		require.False(t, candidate.IsDRWARegistrationDriver(RegistrationReadinessFunctionName), label+": the registration's drivers are not installed")
		output, remaining, driveErr := candidate.DriveDRWARegistration(f.user, sp238Call("DRWAAcknowledgePhase"), 100)
		require.NoError(t, driveErr, label)
		require.Equal(t, vmcommon.Ok, output.ReturnCode, label)
		require.EqualValues(t, 93, remaining, label)
		_, _, driveErr = candidate.DriveDRWARegistration(f.user, sp238Call("DRWAReplicateBootstrapState", []byte("x")), 100)
		require.ErrorIs(t, driveErr, refusal, label+": the owner's refusal is the call's")
		_, _, driveErr = candidate.DriveDRWARegistration(f.user, sp238Call("DRWARedriveBootstrapState"), 100)
		require.ErrorIs(t, driveErr, errInvalidMetaContext, label)
		_, _, driveErr = candidate.DriveDRWARegistration(f.user, sp238Call(RegistrationReadinessFunctionName, []byte(sp238Token)), 100)
		require.ErrorIs(t, driveErr, errInvalidMetaContext, label+": a registration driver never reaches another owner")
		_, _, driveErr = candidate.DriveDRWARegistration(f.user, nil, 100)
		require.ErrorIs(t, driveErr, errInvalidMetaContext, label)
		_, _, driveErr = candidate.DriveDRWARegistration(nil, sp238Call("DRWAAcknowledgePhase"), 100)
		require.ErrorIs(t, driveErr, errInvalidMetaContext, label+": another store")
		require.Equal(t, []string{"DRWAAcknowledgePhase", "DRWAReplicateBootstrapState"}, drove, label)

		callback := func(arguments ...[]byte) *vmcommon.ContractCallInput {
			input := sp279Callback(sp238Token, 0, 0, 50)
			input.Arguments = arguments
			return input
		}
		completion, readErr := candidate.AcknowledgeDRWARegistryDelta(f.user, callback([]byte{0}, []byte(SetupPhaseFunctionName), []byte(sp238Token)))
		require.NoError(t, readErr, label)
		require.EqualValues(t, 11, completion, label)
		_, readErr = candidate.AcknowledgeDRWARegistryDelta(f.user, callback([]byte{0}, []byte(BootstrapStateFunctionName)))
		require.ErrorIs(t, readErr, refusal, label+": the reader's refusal")
		// A callback that names no registered carrier is the registry delta's,
		// which this candidate (no metachain half) does not read; so is one
		// whose second argument is a token identifier.
		_, readErr = candidate.AcknowledgeDRWARegistryDelta(f.user, callback([]byte{0}, []byte(RegistryDeltaFunctionName), []byte(sp238Token)))
		require.ErrorIs(t, readErr, ErrInvalidRegistryAcknowledgment, label)
		_, readErr = candidate.AcknowledgeDRWARegistryDelta(f.user, sp279Callback(sp238Token, 0, 0, 50))
		require.ErrorIs(t, readErr, ErrInvalidRegistryAcknowledgment, label)
		_, readErr = candidate.AcknowledgeDRWARegistryDelta(f.user, callback([]byte{0}))
		require.ErrorIs(t, readErr, ErrInvalidRegistryAcknowledgment, label)
		_, readErr = candidate.AcknowledgeDRWARegistryDelta(nil, callback([]byte{0}, []byte(SetupPhaseFunctionName), []byte(sp238Token)))
		require.ErrorIs(t, readErr, errInvalidMetaContext, label+": another store")
		require.Equal(t, []string{SetupPhaseFunctionName, BootstrapStateFunctionName}, read, label)
	}
	check(candidate, "the open candidate")
	f.commit(t)
	require.NoError(t, f.owner.BeginExecution())
	require.NotSame(t, candidate, f.owner.current)
	check(f.owner.current, "the next candidate")

	// No carrier function's name can be a token identifier, so a registry
	// delta's callback (second argument: the token) selects no other reader.
	for _, name := range MetachainCarrierFunctionNames() {
		require.False(t, vmcommon.ValidateToken([]byte(name)), name)
	}
}
