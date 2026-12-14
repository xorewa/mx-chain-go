package processing

import (
	"errors"
	"strconv"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"

	vmBuiltins "github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
)

// This fixture exercises the adapter after admission. It cannot claim an
// appointment or produce any F09-16 or F09-18 evidence.
type x15C7AdapterRefusals struct {
	t     *testing.T
	meta  func(*drwa.SetupOperations) (drwa.NativeSetupInceptionLeaseOwner, error)
	shard func(uint32, state.AccountsAdapter) (drwa.RootEffectivityReader, error)
}

func (s *x15C7AdapterRefusals) IsInterfaceNil() bool { return s == nil }

func (s *x15C7AdapterRefusals) VerifyC7Appointment(*config.DRWAInitialProgrammeStartup) error {
	s.t.Fatal("an adapter fixture cannot be used for appointment")
	return drwa.ErrNativeC7Binding
}

func (s *x15C7AdapterRefusals) C7MetachainInception(setup *drwa.SetupOperations) (drwa.NativeSetupInceptionLeaseOwner, error) {
	return s.meta(setup)
}

func (s *x15C7AdapterRefusals) C7ShardEffectivity(shard uint32, accounts state.AccountsAdapter) (drwa.RootEffectivityReader, error) {
	return s.shard(shard, accounts)
}

type x15C7UnavailableEffectivity struct{}

func (*x15C7UnavailableEffectivity) IsInterfaceNil() bool { return false }

func (*x15C7UnavailableEffectivity) ReadVerifiedRootEffectivity([]byte, uint64, []byte) (drwa.RootEffectivitySnapshot, error) {
	return drwa.RootEffectivitySnapshot{}, drwa.ErrRootEffectivity
}

func TestQualX15C7MetachainAdapterUsesInstalledSetupAndRefusesMissingLeaseInputs(t *testing.T) {
	unavailable := errors.New("test-only lease input unavailable")
	var boundSetup *drwa.SetupOperations
	var leaseReads int
	adapter := &x15C7AdapterRefusals{t: t, meta: func(setup *drwa.SetupOperations) (drwa.NativeSetupInceptionLeaseOwner, error) {
		require.Nil(t, boundSetup, "initial binding is once")
		boundSetup = setup
		return func(*drwa.RollbackContainment) (*drwa.SetupCurrentFenceVerifier, drwa.NativeSetupInceptionEvidence, error) {
			leaseReads++
			return nil, nil, unavailable
		}, nil
	}}
	genesis, _ := qualSP238HGenesis(t)
	world := qualSP238HLeaseNewWithFeeOwner(t, genesis, nil, nil, func(pcf *processComponentsFactory) {
		pcf.drwaActivationInputs.synthetic = true
		pcf.drwaC7Sources = adapter
	})
	pcf := world.node.pcf
	require.NotNil(t, pcf.drwaC7Activation)
	require.NotNil(t, boundSetup)
	require.Same(t, pcf.drwaSetupOperations, boundSetup)
	require.Zero(t, leaseReads, "binding must await a live activation lease")

	adapter.meta = func(setup *drwa.SetupOperations) (drwa.NativeSetupInceptionLeaseOwner, error) {
		require.Same(t, boundSetup, setup)
		return nil, unavailable
	}
	err := pcf.bindDRWAC7Metachain(boundSetup)
	require.ErrorIs(t, err, unavailable)
	require.ErrorIs(t, err, drwa.ErrNativeC7Binding)

	adapter.meta = func(*drwa.SetupOperations) (drwa.NativeSetupInceptionLeaseOwner, error) { return nil, nil }
	err = pcf.bindDRWAC7Metachain(boundSetup)
	require.ErrorIs(t, err, drwa.ErrSetupOpenFence)
	require.ErrorIs(t, err, drwa.ErrNativeC7Binding)
	require.Zero(t, leaseReads)
}

func TestQualX15C7ShardAdapterUsesShardAndStoreAndRefusesBeforeRegistration(t *testing.T) {
	for _, shardID := range []uint32{0, 1, 2} {
		s := qualSP238HShardOf(t, shardID)
		s.pcf.drwaC7Sources = &x15C7AdapterRefusals{t: t, shard: func(shard uint32, accounts state.AccountsAdapter) (drwa.RootEffectivityReader, error) {
			require.Equal(t, shardID, shard)
			require.Same(t, s.store, accounts)
			return &x15C7UnavailableEffectivity{}, nil
		}}
		require.NoError(t, s.pcf.bindDRWAC7Shard(s.pcf.drwaSetupShard, s.store))
		require.ErrorIs(t, s.pcf.bindDRWAC7Shard(s.pcf.drwaSetupShard, s.store), drwa.ErrNativeC7Binding, "attachment is once")

		entry, err := s.builtIns.Get(drwa.LifecycleSealFunctionName)
		require.NoError(t, err)
		seal := drwa.LifecycleSealOf(entry)
		require.NotNil(t, seal)
		s.pcf.drwaC7Sources = &x15C7AdapterRefusals{t: t, shard: func(uint32, state.AccountsAdapter) (drwa.RootEffectivityReader, error) {
			return nil, drwa.ErrRootEffectivity
		}}
		freshBuiltIns := vmBuiltins.NewBuiltInFunctionContainer()
		err = s.pcf.installDRWASetupShard(s.store, freshBuiltIns, seal)
		require.ErrorIs(t, err, drwa.ErrRootEffectivity)
		require.ErrorIs(t, err, drwa.ErrNativeC7Binding)
		_, err = freshBuiltIns.Get(drwa.SetupPhaseFunctionName)
		require.Error(t, err, "an unbound owner must never publish readiness")
	}
}

// The native activation carrier may deliver a current CEB and SETUP before
// the selected shard is ready. Its existing payload does not authenticate
// the C7 heads or root; any such lagging shard must withhold its own ACK.
func TestQualX15C7NativeActivationFanoutWithholdsReadinessOnLaggingShards(t *testing.T) {
	a := qualSP238HActivationNew(t)
	a.activateAndReplicate()
	reached := a.reached
	phase := []byte("SETUP_READY_ACK")
	cebHash := a.hash(a.genesis)
	open := qualSP225ESDTCall(drwa.SetupPhaseOpenFunctionName, a.token, phase)
	open.CurrentTxHash, open.GasProvided = a.hash([]byte("C7 readiness before local heads")), 1<<30
	opened := reached.run(open)
	require.Equal(t, vmcommon.Ok, opened.ReturnCode, opened.ReturnMessage)
	for shardID, shard := range reached.shards {
		t.Run(strconv.Itoa(shardID), func(t *testing.T) {
			setup := shard.pcf.drwaSetupShard
			calls := qualSP222Released(t, opened, uint8(shardID))
			require.Len(t, calls, 1)
			require.Equal(t, drwa.SetupPhaseFunctionName, calls[0].Function)
			binding := calls[0].Arguments[3]
			ackKey := append([]byte(core.ProtectedKeyPrefix+"DRWA@convergenceAck@"), a.hash(binding)...)
			value := func() []byte {
				system, err := shard.store.LoadAccount(core.SystemAccountAddress)
				require.NoError(t, err)
				raw, _, err := system.(state.UserAccountHandler).RetrieveValue(ackKey)
				require.NoError(t, err)
				return raw
			}
			function, err := shard.builtIns.Get(drwa.LifecycleSealFunctionName)
			require.NoError(t, err)
			hash, _, err := drwa.LifecycleSealOf(function).Dependencies().VerifyCurrentEpoch(a.token, 1)
			require.NoError(t, err)
			require.Equal(t, cebHash, hash, "the activation carrier installed the exact current CEB")
			require.Empty(t, value())
			_, end, err := qualSP224Evaluate(t, shard.hook, qualSP224Header(uint32(shardID), 12, 470, 1235999))
			require.NoError(t, err)
			defer end()
			if shardID == 0 {
				require.NoError(t, setup.Produce(a.token, 1, string(phase), binding), "the same carrier and binding suffice for the existing non-C7 control")
				require.NoError(t, setup.VerifySetupReadiness(a.token, 1))
				require.NotEmpty(t, value())
			}
			beforeACK := value()
			require.NoError(t, setup.BindC7RootEffectivity(&x15C7UnavailableEffectivity{}))
			before := shard.store.JournalLen()
			require.ErrorIs(t, setup.Produce(a.token, 1, string(phase), binding), drwa.ErrNativeC7Binding)
			if shardID == 0 {
				require.ErrorIs(t, setup.VerifySetupReadiness(a.token, 1), drwa.ErrNativeC7Binding, "an existing readiness marker cannot bypass C7")
			}
			require.Equal(t, before, shard.store.JournalLen())
			require.Equal(t, beforeACK, value())
		})
	}
}

// QualX15C7CompositionProbe signals a deliberately incomplete binding. Its
// methods can never supply an appointment, evidence or an operational owner.
func QualX15C7CompositionProbe(t *testing.T) DRWAC7NativeSources {
	return &x15C7AdapterRefusals{t: t}
}

// QualX15C7CorruptMetaCompositionForTests reaches the defensive post-install
// check with a processing factory whose owner graph was left incomplete.
func QualX15C7CorruptMetaCompositionForTests(pcf *processComponentsFactory, t *testing.T) {
	pcf.drwaC7Sources = QualX15C7CompositionProbe(t)
}

func TestQualX15C7SetupInstallationPropagatesAdapterFailure(t *testing.T) {
	build := func(t *testing.T) (*qualSP225Node, *drwaMetaFinalityImport) {
		t.Helper()
		store, _ := qualSP238HGenesis(t)
		node := qualSP225MetaNode(t, true, store)
		pcf := node.pcf
		limits := &pcf.drwaInitialProgrammeStartup.Limits
		limits.Records, limits.RetainedBytes, limits.NewRecordsPerEpoch = 100, 1<<20, 50
		pcf.drwaActivationInputs = &drwaActivationInputs{gas: 4000000, total: 4, ordinary: 2, protected: 2}
		pcf.drwaRegistrationIngressInputs = &drwaRegistrationIngressInputs{maxValidity: 100}
		owners := qualSP238HOwners(t, node)
		require.NoError(t, pcf.installDRWARegistrationIngress(node.owner))
		require.NoError(t, installDRWARegistrationOwners(node.owner, owners))
		return node, owners
	}
	t.Run("setup adapter unavailable", func(t *testing.T) {
		node, owners := build(t)
		pcf := node.pcf
		unavailable := errors.New("test-only C7 adapter unavailable")
		pcf.drwaC7Sources = &x15C7AdapterRefusals{t: t, meta: func(*drwa.SetupOperations) (drwa.NativeSetupInceptionLeaseOwner, error) {
			return nil, unavailable
		}}
		require.NoError(t, pcf.installDRWAActivationIngress(node.owner, owners))
		require.NotNil(t, pcf.drwaC7Activation)
		err := pcf.installDRWASetupOperations(node.owner, owners)
		require.ErrorIs(t, err, unavailable)
		require.ErrorIs(t, err, drwa.ErrNativeC7Binding)
		require.Nil(t, pcf.drwaSetupOperations, "the factory does not publish the incomplete setup owner")
	})
	t.Run("activation name already registered", func(t *testing.T) {
		node, owners := build(t)
		node.pcf.drwaC7Sources = QualX15C7CompositionProbe(t)
		err := node.owner.SetLeaseOperation(vm.DRWAActivationFunction, func(drwa.LeaseOperationCall) (*vmcommon.VMOutput, error) {
			return nil, drwa.ErrNativeC7Binding
		})
		require.NoError(t, err)
		require.ErrorIs(t, node.pcf.installDRWAActivationIngress(node.owner, owners), drwa.ErrInvalidRegistryRegistration)
		require.Nil(t, node.pcf.drwaC7Activation, "failed registration does not publish a C7 entry")
	})
}
