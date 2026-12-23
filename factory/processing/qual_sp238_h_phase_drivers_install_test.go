package processing

import (
	"testing"

	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/process/drwa"
)

// SP2-38: the metachain node of a deployment whose convergence host has the
// bootstrap family's owner constructs the producers of the bootstrap-state
// and activation-state calls, the presenter and their drivers, and registers
// them in its dispatch: the five driver functions are taken, the callbacks of
// the two calls have their readers, and a driver
// call through the node's system VM reaches its owner (a refusal of the
// owner, not "function not found"). A node whose host has no such owner, and
// an ordinary node, register nothing.
func TestQualSP238PhaseDriversAreConstructedAndRegisteredOnTheMetachainNode(t *testing.T) {
	drive := func(*vmcommon.ContractCallInput, uint64) (*vmcommon.VMOutput, uint64, error) { return nil, 0, nil }
	read := func(*vmcommon.ContractCallInput) (uint64, error) { return 0, nil }
	var inputs *drwaActivationInputs
	build := func(owned bool) (*qualSP225Node, *drwaMetaFinalityImport) {
		node := qualSP238IngressNode(t, true,
			qualSP238HRegisteredStore(t, qualSP225GenesisStore(t), qualSP225Regulated))
		node.pcf.drwaActivationInputs = inputs
		node.pcf.drwaRegistrationIngressInputs = &drwaRegistrationIngressInputs{maxValidity: 100}
		require.NoError(t, node.pcf.installDRWARegistrationIngress(node.owner))
		owners := qualSP238Owners(t, node)
		limits := &node.pcf.drwaInitialProgrammeStartup.Limits
		limits.FieldBytes, limits.RoleBytes, limits.Members = 2048, 64, 8
		if owned {
			qualSP238BindBootstrapReadiness(t, node, owners)
		}
		return node, owners
	}
	names := drwa.PhaseDriverFunctionNames()
	require.Len(t, names, 5)

	node, owners := build(true)
	require.Nil(t, owners.DRWAPhaseAcknowledgements())
	require.NoError(t, node.pcf.installDRWAActivationIngress(node.owner, owners))
	require.NotNil(t, owners.DRWAPhaseAcknowledgements(), "the node's presenter, for the owners of further phases")
	// Without a price the phase acknowledgement is NOT registered: no node
	// verifies evidence for nothing. The other four are.
	for _, name := range names {
		if name == drwa.PhaseAcknowledgeFunctionName {
			continue
		}
		require.ErrorIs(t, node.owner.SetDriverOperation(name, drive), drwa.ErrInvalidRegistryRegistration, name+" is registered")
	}
	for _, carrier := range []string{drwa.BootstrapStateFunctionName, drwa.ActivationStateFunctionName} {
		require.ErrorIs(t, node.owner.SetCarrierOutcome(carrier, read), drwa.ErrInvalidRegistryRegistration, carrier+" has its reader")
	}
	// The lifecycle seal's, the setup phase's and the admin effect's
	// callbacks are other owners': this installer leaves their names free.
	for _, carrier := range []string{drwa.LifecycleSealFunctionName, drwa.SetupPhaseFunctionName, drwa.AdminEffectFunctionName} {
		require.NoError(t, node.owner.SetCarrierOutcome(carrier, read), carrier)
	}
	// The presenter has the bootstrap phase's source, once.
	require.Error(t, owners.DRWAPhaseAcknowledgements().SetPhase(drwa.ConvergenceFamilyBootstrap, drwa.BootstrapReadinessPhase, nil, nil))
	// Each installed native family has its own first-consumer phase source.
	// Re-registration must refuse instead of replacing the selected source.
	for _, row := range []struct{ family, phase string }{
		{drwa.ConvergenceFamilyCEB, "CLOSURE_ACK"},
		{drwa.ConvergenceFamilyContinuation, "cancellation-fence"},
		{drwa.ConvergenceFamilyRecoveryCEB, "PREPARED_ACK"},
		{drwa.ConvergenceFamilyRebindFence, "FENCE_ACTIVATION_ACK"},
		{drwa.ConvergenceFamilyRoot, "ROOT_FENCE_ACK"},
		{drwa.ConvergenceFamilyRetirement, "TERMINAL_ATTESTATION"},
	} {
		require.ErrorIs(t, owners.DRWAPhaseAcknowledgements().SetPhase(row.family, row.phase, owners.bootstrapReadiness.owner, nil),
			drwa.ErrPhaseAcknowledgement, row.family)
	}

	// Through the node's system VM a driver call reaches its owner; the
	// unpriced phase acknowledgement is answered as any unknown function.
	require.NoError(t, node.owner.BeginExecution())
	for _, name := range names {
		ordinary, ordinaryErr := node.system.RunSmartContractCall(qualSP225ESDTCall(name, []byte("FRESH-abcdef")))
		require.NoError(t, ordinaryErr, name)
		require.Equal(t, vmcommon.FunctionNotFound, ordinary.ReturnCode, name+" must not enter a driver without membership")
		output, err := node.system.RunSmartContractCall(qualSP225ESDTCall(name, []byte(qualSP225Regulated)))
		require.NoError(t, err, name)
		if name == drwa.PhaseAcknowledgeFunctionName {
			require.Equal(t, vmcommon.FunctionNotFound, output.ReturnCode, name)
		} else {
			require.Equal(t, vmcommon.UserError, output.ReturnCode, name)
			require.Equal(t, "DRWA registration driver operation refused", output.ReturnMessage, name)
		}
		node.requireUntouched(t)
	}
	require.NoError(t, node.owner.SetDriverOperation(drwa.PhaseAcknowledgeFunctionName, drive), "the name was free")

	// With a price (set by a test only) all five are registered, and the
	// phase acknowledgement reaches its owner.
	inputs = &drwaActivationInputs{acknowledgeGas: 700}
	priced, pricedOwners := build(true)
	inputs = nil
	require.NoError(t, priced.pcf.installDRWAActivationIngress(priced.owner, pricedOwners))
	for _, name := range names {
		require.ErrorIs(t, priced.owner.SetDriverOperation(name, drive), drwa.ErrInvalidRegistryRegistration, name+" is registered")
	}
	require.NoError(t, priced.owner.BeginExecution())
	output, err := priced.system.RunSmartContractCall(qualSP225ESDTCall(drwa.PhaseAcknowledgeFunctionName, []byte("CEB"), []byte("CLOSURE_ACK"), []byte(qualSP225Regulated)))
	require.NoError(t, err)
	require.Equal(t, vmcommon.UserError, output.ReturnCode)
	require.Equal(t, "DRWA registration driver operation refused", output.ReturnMessage)

	// A host without the bootstrap family's owner: nothing is registered.
	node, owners = build(false)
	require.NoError(t, node.pcf.installDRWAActivationIngress(node.owner, owners))
	require.Nil(t, owners.DRWAPhaseAcknowledgements())
	for _, name := range names {
		require.NoError(t, node.owner.SetDriverOperation(name, drive), name)
	}
	// An ordinary node answers the names as any unknown function.
	ordinary := qualSP238IngressNode(t, false)
	for _, name := range names {
		output, err := ordinary.system.RunSmartContractCall(qualSP225ESDTCall(name, []byte("FRESH-abcdef")))
		require.NoError(t, err, name)
		require.Equal(t, vmcommon.FunctionNotFound, output.ReturnCode, name)
	}
}
