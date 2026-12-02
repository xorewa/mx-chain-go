package processing

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/factory"
	"github.com/multiversx/mx-chain-go/process/drwa"
)

type f2SecondMarshalizerRefusal struct {
	factory.CoreComponentsHolder
	calls int
}

func (c *f2SecondMarshalizerRefusal) InternalMarshalizer() marshal.Marshalizer {
	c.calls++
	if c.calls == 2 {
		return nil
	}
	return c.CoreComponentsHolder.InternalMarshalizer()
}

func TestQualF2AdminInstallationAtomic(t *testing.T) {
	for _, fault := range []string{"binding constructor", "binding setter"} {
		t.Run(fault, func(t *testing.T) {
			n := qualSP222ShardNode(t, true)
			container := qualSP225BuiltIns(t, n.pcf, n.store).BuiltInFunctionContainer()
			root, err := n.store.RootHash()
			require.NoError(t, err)
			journal := n.store.JournalLen()
			_, absent := container.Get(drwa.AdminEffectFunctionName)
			require.Error(t, absent)
			var destination *drwa.AdminEffectFunction
			var want error
			switch fault {
			case "binding constructor":
				_, want = drwa.NewRegistrationBindingSource(n.store, nil, n.pcf.coreData.Hasher(), n.pcf.drwaInitialProgrammeStartup.Limits.RecordBytes)
				core := &f2SecondMarshalizerRefusal{CoreComponentsHolder: n.pcf.coreData}
				n.pcf.coreData = core
				destination, err = n.pcf.installDRWAAdminEffects(n.store, container, n.pcf.drwaShardRegistrySource)
				require.Equal(t, 2, core.calls)
			case "binding setter":
				want = drwa.ErrInvalidAdminEffect
				destination, err = n.pcf.installDRWAAdminEffects(n.store, container, n.pcf.drwaShardRegistrySource,
					func(f *drwa.AdminEffectFunction, source drwa.AdminEffectBindingSource) error {
						require.NoError(t, f.SetGenesisBindingSource(source))
						return f.SetGenesisBindingSource(source)
					})
			}
			require.EqualError(t, err, want.Error())
			require.Nil(t, destination)
			_, err = container.Get(drwa.AdminEffectFunctionName)
			require.EqualError(t, err, absent.Error())
			after, err := n.store.RootHash()
			require.NoError(t, err)
			require.Equal(t, root, after)
			require.Equal(t, journal, n.store.JournalLen())
		})
	}
}

type f2WithdrawnHeaderTime struct {
	drwa.HeaderTimeSource
	calls int
}

func (h *f2WithdrawnHeaderTime) IsInterfaceNil() bool {
	h.calls++
	return h.calls > 1
}

func TestQualF2PhaseInstallationAtomic(t *testing.T) {
	faults := []struct {
		name   string
		want   error
		inject func(*phaseDriverConstruction)
	}{
		{"presenter", drwa.ErrPhaseAcknowledgement, func(b *phaseDriverConstruction) {
			b.phaseSource = func(drwa.PhaseTransitionSource) drwa.PhaseTransitionSource { return nil }
		}},
		{"activation constructor", drwa.ErrActivationState, func(b *phaseDriverConstruction) {
			b.activationPhase = func(*drwa.BootstrapReadinessOrigin) *drwa.BootstrapReadinessOrigin { return nil }
		}},
		{"activation limits", drwa.ErrActivationState, func(b *phaseDriverConstruction) {
			b.activationLimits = func(drwa.RegistrationResourceLimits) drwa.RegistrationResourceLimits {
				return drwa.RegistrationResourceLimits{}
			}
		}},
		{"driver constructor", drwa.ErrPhaseDriver, func(b *phaseDriverConstruction) {
			b.driverBootstrap = func(*drwa.BootstrapStateOrigin) *drwa.BootstrapStateOrigin { return nil }
		}},
		{"driver activation", drwa.ErrPhaseDriver, func(b *phaseDriverConstruction) {
			b.driverActivation = func(*drwa.ActivationStateOrigin) *drwa.ActivationStateOrigin { return nil }
		}},
		{"price", drwa.ErrPhaseDriver, func(b *phaseDriverConstruction) {
			b.acknowledgePrice = func(uint64) uint64 { return 0 }
		}},
		{"header time", drwa.ErrPhaseDriver, nil},
	}
	for _, fault := range faults {
		t.Run(fault.name, func(t *testing.T) {
			genesis, _ := qualSP238HGenesis(t)
			w := qualSP238HLeaseNew(t, genesis)
			pcf := w.node.pcf
			owner, err := drwa.NewMetaClassification(drwa.ArgsMetaClassification{
				Accounts: pcf.state.AccountsAdapter(), PeerAccounts: pcf.state.PeerAccounts(), Coordinator: pcf.bootstrapComponents.ShardCoordinator(),
			})
			require.NoError(t, err)
			variant := *w.owners
			variant.bootstrapState, variant.activationState, variant.phaseAcknowledgements = nil, nil, nil
			store := pcf.state.AccountsAdapter()
			root, err := store.RootHash()
			require.NoError(t, err)
			journal := store.JournalLen()
			build := concretePhaseDriverConstruction()
			require.NotNil(t, pcf.drwaActivationInputs)
			priced := *pcf.drwaActivationInputs
			priced.acknowledgeGas = 1
			pcf.drwaActivationInputs = &priced
			if fault.inject != nil {
				fault.inject(&build)
			} else {
				source := &f2WithdrawnHeaderTime{HeaderTimeSource: pcf.drwaMetaHeaderTime.source}
				pcf.drwaMetaHeaderTime.source = source
				t.Cleanup(func() { require.Equal(t, 2, source.calls) })
			}
			require.ErrorIs(t, pcf.installDRWAPhaseDrivers(owner, &variant, w.owners.convergence, build), fault.want)
			require.Nil(t, variant.bootstrapState)
			require.Nil(t, variant.activationState)
			require.Nil(t, variant.phaseAcknowledgements)
			another := func(*vmcommon.ContractCallInput, uint64) (*vmcommon.VMOutput, uint64, error) {
				return nil, 0, drwa.ErrPhaseDriver
			}
			for _, name := range drwa.PhaseDriverFunctionNames() {
				require.NoError(t, owner.SetDriverOperation(name, another), name)
			}
			for _, name := range []string{drwa.BootstrapStateFunctionName, drwa.ActivationStateFunctionName} {
				require.NoError(t, owner.SetCarrierOutcome(name, func(*vmcommon.ContractCallInput) (uint64, error) { return 0, drwa.ErrPhaseDriver }), name)
			}
			after, err := store.RootHash()
			require.NoError(t, err)
			require.Equal(t, root, after)
			require.Equal(t, journal, store.JournalLen())
		})
	}
}

type f2IngressConstruction struct {
	*drwa.RegistrationIngress
	fault string
}

func (c f2IngressConstruction) WithdrawalOperation(gas, validity uint64) (drwa.LeaseOperation, error) {
	if c.fault == drwa.AdmissionWithdrawalFunctionName {
		gas = 0
	}
	return c.RegistrationIngress.WithdrawalOperation(gas, validity)
}

func (c f2IngressConstruction) IntentCancellationOperation(gas, validity uint64) (drwa.LeaseOperation, error) {
	if c.fault == drwa.IntentCancellationFunctionName {
		gas = 0
	}
	return c.RegistrationIngress.IntentCancellationOperation(gas, validity)
}

func (c f2IngressConstruction) EnrolmentOperation(gas uint64) (drwa.LeaseOperation, error) {
	if c.fault == drwa.ProgrammeEnrolmentFunctionName {
		gas = 0
	}
	return c.RegistrationIngress.EnrolmentOperation(gas)
}

func (c f2IngressConstruction) AdmissionOperation(gas, validity uint64) (drwa.LeaseOperation, error) {
	if c.fault == drwa.AdmissionDecisionFunctionName {
		gas = 0
	}
	return c.RegistrationIngress.AdmissionOperation(gas, validity)
}

func TestQualF2IngressConstructionRefusalsBeforeInstallation(t *testing.T) {
	names := []string{drwa.AdmissionWithdrawalFunctionName, drwa.IntentCancellationFunctionName, drwa.ProgrammeEnrolmentFunctionName, drwa.AdmissionDecisionFunctionName}
	for _, fault := range names {
		t.Run(fault, func(t *testing.T) {
			n := qualSP238IngressNode(t, true)
			n.pcf.drwaRegistrationIngressInputs = &drwaRegistrationIngressInputs{maxValidity: 100, withdrawGas: 4, cancelGas: 3, enrolGas: 2, admitGas: 1}
			root, err := n.user.RootHash()
			require.NoError(t, err)
			journal := n.user.JournalLen()
			ingress, err := n.pcf.newDRWARegistrationIngress()
			require.NoError(t, err)
			require.NotNil(t, ingress)
			err = n.pcf.installDRWARegistrationIngress(n.owner, func(actual *drwa.RegistrationIngress) registrationIngressOperations {
				return f2IngressConstruction{RegistrationIngress: actual, fault: fault}
			})
			require.ErrorIs(t, err, drwa.ErrRegistrationIngress)
			require.Nil(t, n.pcf.DRWARegistrationIngress())
			require.NoError(t, n.owner.SetRegistrationIngress(ingress))
			for _, name := range names {
				require.NoError(t, n.owner.SetLeaseOperation(name, func(drwa.LeaseOperationCall) (*vmcommon.VMOutput, error) { return nil, drwa.ErrRegistrationIngress }), name)
			}
			after, err := n.user.RootHash()
			require.NoError(t, err)
			require.Equal(t, root, after)
			require.Equal(t, journal, n.user.JournalLen())
		})
	}
}

func TestQualF2PhaseInstallPreservesExistingDispatchOnLateDriverConflict(t *testing.T) {
	genesis, _ := qualSP238HGenesis(t)
	w := qualSP238HLeaseNew(t, genesis)
	pcf := w.node.pcf
	owner, err := drwa.NewMetaClassification(drwa.ArgsMetaClassification{
		Accounts: pcf.state.AccountsAdapter(), PeerAccounts: pcf.state.PeerAccounts(), Coordinator: pcf.bootstrapComponents.ShardCoordinator(),
	})
	require.NoError(t, err)
	variant := *w.owners
	variant.bootstrapState, variant.activationState, variant.phaseAcknowledgements = nil, nil, nil
	names := drwa.PhaseDriverFunctionNames()
	last := names[len(names)-1]
	another := func(*vmcommon.ContractCallInput, uint64) (*vmcommon.VMOutput, uint64, error) {
		return nil, 0, drwa.ErrPhaseDriver
	}
	require.NoError(t, owner.SetDriverOperation(last, another))
	store := pcf.state.AccountsAdapter()
	root, err := store.RootHash()
	require.NoError(t, err)
	journal := store.JournalLen()
	require.ErrorIs(t, pcf.installDRWAPhaseDrivers(owner, &variant, w.owners.convergence), drwa.ErrInvalidRegistryRegistration)
	require.Nil(t, variant.bootstrapState)
	require.Nil(t, variant.activationState)
	require.Nil(t, variant.phaseAcknowledgements)
	for _, name := range names {
		if name == last {
			require.ErrorIs(t, owner.SetDriverOperation(name, another), drwa.ErrInvalidRegistryRegistration)
		} else {
			require.NoError(t, owner.SetDriverOperation(name, another), name)
		}
	}
	for _, name := range []string{drwa.BootstrapStateFunctionName, drwa.ActivationStateFunctionName} {
		require.NoError(t, owner.SetCarrierOutcome(name, func(*vmcommon.ContractCallInput) (uint64, error) { return 0, drwa.ErrPhaseDriver }), name)
	}
	after, err := store.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after)
	require.Equal(t, journal, store.JournalLen())
}
