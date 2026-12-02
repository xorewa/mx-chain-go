package processing

import (
	"errors"
	"testing"

	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/testscommon"
)

// installDRWAPhaseDrivers on the factory-built metachain (the lease world)
// over a node composition the installation must refuse, each against its
// control:
//   - a classification owner on which another owner already holds the
//     outcome reader of the bootstrap-state call, or of the activation-state
//     call (no driver name taken): the installation returns that owner's
//     error and gives no presenter; on a fresh owner with nothing taken it
//     installs;
//   - a network of 256 shards, more than a carried effect can have legs
//     (255): the bootstrap producer's construction refuses and the
//     installation returns ErrBootstrapState; with 255 shards that producer
//     is created (the installation then goes on).
func TestQualSP238PhaseDriversInstallationRefusesAnUnusableComposition(t *testing.T) {
	genesis, _ := qualSP238HGenesis(t)
	fresh := func(w *qualSP238HLease) *drwa.MetaClassification {
		owner, err := drwa.NewMetaClassification(drwa.ArgsMetaClassification{Accounts: w.node.pcf.state.AccountsAdapter(),
			PeerAccounts: w.node.pcf.state.PeerAccounts(), Coordinator: w.node.pcf.bootstrapComponents.ShardCoordinator()})
		require.NoError(t, err)
		return owner
	}
	variantOf := func(w *qualSP238HLease) *drwaMetaFinalityImport {
		variant := *w.owners
		variant.phaseAcknowledgements, variant.bootstrapState, variant.activationState = nil, nil, nil
		return &variant
	}
	other := func(*vmcommon.ContractCallInput) (uint64, error) { return 0, errors.New("another owner's reader") }

	// The control: a fresh owner, nothing taken.
	w := qualSP238HLeaseNew(t, genesis)
	variant := variantOf(w)
	require.NoError(t, w.node.pcf.installDRWAPhaseDrivers(fresh(w), variant, w.owners.convergence), "control")
	require.NotNil(t, variant.phaseAcknowledgements, "control: the presenter")

	for _, name := range []string{drwa.BootstrapStateFunctionName, drwa.ActivationStateFunctionName} {
		w := qualSP238HLeaseNew(t, genesis)
		owner := fresh(w)
		require.NoError(t, owner.SetCarrierOutcome(name, other), name)
		variant := variantOf(w)
		err := w.node.pcf.installDRWAPhaseDrivers(owner, variant, w.owners.convergence)
		require.ErrorIs(t, err, drwa.ErrInvalidRegistryRegistration, "%s's outcome reader is taken", name)
		require.Nil(t, variant.phaseAcknowledgements, "%s: no presenter", name)
		require.Nil(t, variant.bootstrapState)
		require.Nil(t, variant.activationState)
		for _, driver := range drwa.PhaseDriverFunctionNames() {
			require.NoError(t, owner.SetDriverOperation(driver, func(*vmcommon.ContractCallInput, uint64) (*vmcommon.VMOutput, uint64, error) {
				return nil, 0, drwa.ErrPhaseDriver
			}), driver)
		}
		for _, carrier := range []string{drwa.BootstrapStateFunctionName, drwa.ActivationStateFunctionName} {
			if carrier == name {
				require.ErrorIs(t, owner.SetCarrierOutcome(carrier, other), drwa.ErrInvalidRegistryRegistration)
			} else {
				require.NoError(t, owner.SetCarrierOutcome(carrier, other))
			}
		}
		t.Logf("SP2-38_INSTALL_COMPOSITION %s taken: %v", name, err)
	}

	for shards, admitted := range map[uint32]bool{255: true, 256: false} {
		w := qualSP238HLeaseNew(t, genesis)
		owner := fresh(w)
		w.node.pcf.bootstrapComponents = &qualG25Bootstrap{coordinator: &testscommon.ShardsCoordinatorMock{CurrentShard: 0xFFFFFFFF, NoShards: shards}}
		variant := variantOf(w)
		err := w.node.pcf.installDRWAPhaseDrivers(owner, variant, w.owners.convergence)
		t.Logf("SP2-38_INSTALL_COMPOSITION %d shards: %v", shards, err)
		if admitted {
			require.NotErrorIs(t, err, drwa.ErrBootstrapState, "%d shards: the producer is created", shards)
			continue
		}
		require.ErrorIs(t, err, drwa.ErrBootstrapState, "%d shards", shards)
		require.Nil(t, variant.phaseAcknowledgements)
		require.Nil(t, variant.bootstrapState)
	}
}
