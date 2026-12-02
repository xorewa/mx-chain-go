package processing

import (
	"testing"

	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/process/drwa"
)

// A second complete ingress installation must not replace the existing
// ingress or change the ledger. It is rejected before any lease registration.
func TestQualF5IngressInstallerRefusesSecondOwnerWithoutReplacement(t *testing.T) {
	n := qualSP238IngressNode(t, true)
	n.pcf.drwaRegistrationIngressInputs = &drwaRegistrationIngressInputs{
		maxValidity: 100, intentGas: 5000000, withdrawGas: 4000000,
		cancelGas: 3000000, enrolGas: 2000000, admitGas: 1000000,
	}
	before, err := n.user.RootHash()
	require.NoError(t, err)
	journal := n.user.JournalLen()
	require.NoError(t, n.pcf.installDRWARegistrationIngress(n.owner))
	first := n.pcf.DRWARegistrationIngress()
	require.NotNil(t, first)
	root, err := n.user.RootHash()
	require.NoError(t, err)
	require.Equal(t, before, root)
	require.Equal(t, journal, n.user.JournalLen())

	// The attempted replacement has different pricing, so it is not a
	// vacuous repeat of the same profile.
	second := *n.pcf.drwaRegistrationIngressInputs
	second.intentGas++
	n.pcf.drwaRegistrationIngressInputs = &second
	require.ErrorIs(t, n.pcf.installDRWARegistrationIngress(n.owner), drwa.ErrInvalidRegistryRegistration)
	require.Same(t, first, n.pcf.DRWARegistrationIngress())
	root, err = n.user.RootHash()
	require.NoError(t, err)
	require.Equal(t, before, root)
	require.Equal(t, journal, n.user.JournalLen())
	noReplacement := func(drwa.LeaseOperationCall) (*vmcommon.VMOutput, error) {
		return nil, drwa.ErrRegistrationIngress
	}
	for _, name := range []string{
		drwa.AdmissionWithdrawalFunctionName, drwa.IntentCancellationFunctionName,
		drwa.ProgrammeEnrolmentFunctionName, drwa.AdmissionDecisionFunctionName,
	} {
		require.ErrorIs(t, n.owner.SetLeaseOperation(name, noReplacement), drwa.ErrInvalidRegistryRegistration, name)
	}
}

// A refused duplicate AdminEffect installation must preserve the exact
// native built-in that was installed by the successful first construction.
func TestQualF5AdminEffectInstallerIsReadOnlyAndKeepsExistingDestination(t *testing.T) {
	n := qualSP222ShardNode(t, true)
	container := qualSP225BuiltIns(t, n.pcf, n.store).BuiltInFunctionContainer()
	before, err := n.store.RootHash()
	require.NoError(t, err)
	journal := n.store.JournalLen()

	destination, err := n.pcf.installDRWAAdminEffects(n.store, container, n.pcf.drwaShardRegistrySource)
	require.NoError(t, err)
	require.NotNil(t, destination)
	installed, err := container.Get(drwa.AdminEffectFunctionName)
	require.NoError(t, err)
	require.Same(t, destination, installed)

	refusal := container.Add(drwa.AdminEffectFunctionName, destination)
	require.Error(t, refusal)
	again, err := n.pcf.installDRWAAdminEffects(n.store, container, n.pcf.drwaShardRegistrySource)
	require.ErrorIs(t, err, refusal)
	require.Nil(t, again)
	installed, err = container.Get(drwa.AdminEffectFunctionName)
	require.NoError(t, err)
	require.Same(t, destination, installed)

	after, err := n.store.RootHash()
	require.NoError(t, err)
	require.Equal(t, before, after)
	require.Equal(t, journal, n.store.JournalLen())
}

// Missing phase prerequisites refuse construction before any owner is
// installed. Once the prerequisite is restored, a fresh owner registers the
// complete driver set. Neither path modifies the metachain ledger.
func TestQualF5PhaseDriverInstallerRequiresHostAndRegistersCompleteSet(t *testing.T) {
	genesis, _ := qualSP238HGenesis(t)
	w := qualSP238HLeaseNew(t, genesis)
	owner, err := drwa.NewMetaClassification(drwa.ArgsMetaClassification{
		Accounts: w.node.pcf.state.AccountsAdapter(), PeerAccounts: w.node.pcf.state.PeerAccounts(),
		Coordinator: w.node.pcf.bootstrapComponents.ShardCoordinator(),
	})
	require.NoError(t, err)
	variant := *w.owners
	variant.bootstrapState, variant.activationState, variant.phaseAcknowledgements = nil, nil, nil
	store := w.node.pcf.state.AccountsAdapter()
	root, err := store.RootHash()
	require.NoError(t, err)
	journal := store.JournalLen()

	require.ErrorIs(t, w.node.pcf.installDRWAPhaseDrivers(owner, &variant, nil), drwa.ErrPhaseAcknowledgement)
	require.Nil(t, variant.bootstrapState)
	require.Nil(t, variant.activationState)
	require.Nil(t, variant.phaseAcknowledgements)
	after, err := store.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after)
	require.Equal(t, journal, store.JournalLen())

	require.NoError(t, w.node.pcf.installDRWAPhaseDrivers(owner, &variant, w.owners.convergence))
	require.NotNil(t, variant.bootstrapState)
	require.NotNil(t, variant.activationState)
	require.NotNil(t, variant.phaseAcknowledgements)
	another := func(*vmcommon.ContractCallInput, uint64) (*vmcommon.VMOutput, uint64, error) {
		return nil, 0, drwa.ErrPhaseDriver
	}
	for _, name := range drwa.PhaseDriverFunctionNames() {
		if name == drwa.PhaseAcknowledgeFunctionName &&
			(w.node.pcf.drwaActivationInputs == nil || w.node.pcf.drwaActivationInputs.acknowledgeGas == 0) {
			require.NoError(t, owner.SetDriverOperation(name, another), "unpriced acknowledgements were not installed")
		} else {
			require.ErrorIs(t, owner.SetDriverOperation(name, another), drwa.ErrInvalidRegistryRegistration, name)
		}
	}
	for _, name := range []string{drwa.BootstrapStateFunctionName, drwa.ActivationStateFunctionName} {
		require.ErrorIs(t, owner.SetCarrierOutcome(name, func(*vmcommon.ContractCallInput) (uint64, error) {
			return 0, drwa.ErrPhaseDriver
		}), drwa.ErrInvalidRegistryRegistration, name)
	}
	after, err = store.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after)
	require.Equal(t, journal, store.JournalLen())
}
