package processing

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	factoryCore "github.com/multiversx/mx-chain-go/factory/core"
	factoryMock "github.com/multiversx/mx-chain-go/factory/mock"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	"github.com/multiversx/mx-chain-go/vm"
)

func TestQualF1SyntheticLifecycleWiring(t *testing.T) {
	const section = "[DRWASyntheticLifecycle]\n"
	const classification = "ClassifiedSyntheticQualification = true\n"
	const validity = "MaxCertificateValidityMilliseconds = 100\n"
	// These small values are test fixtures, not admitted profile values.
	const prices = "IntentGas = 11\nAuthorityInstallationGas = 12\nAdmissionWithdrawalGas = 13\nIntentCancellationGas = 14\nProgrammeEnrolmentGas = 15\nIssuerAdmissionGas = 16\nPhaseAcknowledgementGas = 18\n"
	const activationGas = "ActivationGas = 17\n"
	const capacities = "ActionTotalCapacity = 4\nActionOrdinaryCapacity = 2\nActionProtectedCapacity = 2\n"
	load := func(t *testing.T, deployment bool, body string) *qualSP225Node {
		t.Helper()
		node := qualSP238IngressNode(t, deployment)
		raw := []byte("DRWAEnforcementEnableEpoch = 12\n" + body)
		pin := sha256.Sum256(raw)
		path := filepath.Join(t.TempDir(), "drwa.toml")
		require.NoError(t, os.WriteFile(path, raw, 0600))
		candidate, err := factoryCore.NewDRWAConfigurationCandidateFromPinnedOverlay(qualS1EffectiveConfigs(t), path, pin, int64(len(raw)), factoryCore.DRWAConfigurationSupport{ProcessorV1: true, RelayedV3: true})
		require.NoError(t, err)
		node.pcf.drwaConfigurationCandidate = candidate
		node.pcf.configureDRWASyntheticLifecycle()
		return node
	}
	full := section + classification + validity + prices + activationGas + capacities
	for _, tc := range []struct {
		name       string
		deployment bool
		body       string
	}{
		{"absent", true, ""},
		{"unclassified", true, section + validity + prices + activationGas + capacities},
		{"missing validity", true, section + classification + prices + activationGas + capacities},
		{"ordinary", false, full},
	} {
		t.Run(tc.name, func(t *testing.T) {
			node := load(t, tc.deployment, tc.body)
			require.Nil(t, node.pcf.drwaRegistrationIngressInputs)
			require.Nil(t, node.pcf.drwaActivationInputs)
			require.NoError(t, node.pcf.installDRWARegistrationIngress(node.owner))
			require.Nil(t, node.pcf.DRWARegistrationIngress())
		})
	}
	t.Run("unpinned", func(t *testing.T) {
		node := qualSP238IngressNode(t, true)
		candidate, _, _ := qualS1OverlayCandidate(t, 12)
		node.pcf.drwaConfigurationCandidate = candidate
		node.pcf.configureDRWASyntheticLifecycle()
		require.Nil(t, node.pcf.drwaRegistrationIngressInputs)
		require.Nil(t, node.pcf.drwaActivationInputs)
	})
	for _, tc := range []struct {
		name, activation string
	}{
		{"missing price", capacities},
		{"missing total", activationGas + "ActionOrdinaryCapacity = 2\nActionProtectedCapacity = 2\n"},
		{"missing ordinary", activationGas + "ActionTotalCapacity = 4\nActionProtectedCapacity = 2\n"},
		{"missing protected", activationGas + "ActionTotalCapacity = 4\nActionOrdinaryCapacity = 2\n"},
		{"invalid partition", activationGas + "ActionTotalCapacity = 4\nActionOrdinaryCapacity = 2\nActionProtectedCapacity = 3\n"},
		{"ordinary exceeds total", activationGas + "ActionTotalCapacity = 1\nActionOrdinaryCapacity = 2\nActionProtectedCapacity = 2\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			node := load(t, true, section+classification+validity+prices+tc.activation)
			require.NotNil(t, node.pcf.drwaRegistrationIngressInputs)
			require.Equal(t, &drwaActivationInputs{synthetic: true, acknowledgeGas: 18}, node.pcf.drwaActivationInputs)
		})
	}
	t.Run("registration alone", func(t *testing.T) {
		node := load(t, true, section+classification+validity)
		require.Equal(t, &drwaRegistrationIngressInputs{maxValidity: 100}, node.pcf.drwaRegistrationIngressInputs)
		require.Equal(t, &drwaActivationInputs{synthetic: true}, node.pcf.drwaActivationInputs)
		require.NoError(t, node.pcf.installDRWARegistrationIngress(node.owner))
		require.NotNil(t, node.pcf.DRWARegistrationIngress())
		noop := func(drwa.LeaseOperationCall) (*vmcommon.VMOutput, error) { return nil, nil }
		for _, operation := range []string{drwa.AdmissionWithdrawalFunctionName, drwa.IntentCancellationFunctionName, drwa.ProgrammeEnrolmentFunctionName, drwa.AdmissionDecisionFunctionName, vm.DRWAActivationFunction} {
			require.NoError(t, node.owner.SetLeaseOperation(operation, noop), operation)
		}
	})
	proposal, err := os.ReadFile("../../docs/drwa/SYNTHETIC_PROFILE_PROPOSAL.toml")
	require.NoError(t, err)
	for _, tc := range []struct {
		name, body   string
		registration *drwaRegistrationIngressInputs
		activation   *drwaActivationInputs
	}{
		{"all explicit", full, &drwaRegistrationIngressInputs{maxValidity: 100, intentGas: 11, installGas: 12, withdrawGas: 13, cancelGas: 14, enrolGas: 15, admitGas: 16}, &drwaActivationInputs{synthetic: true, gas: 17, total: 4, ordinary: 2, protected: 2, acknowledgeGas: 18}},
		{"actual proposal", string(proposal), &drwaRegistrationIngressInputs{maxValidity: 596000, intentGas: 104173600, installGas: 194936000, withdrawGas: 161289600, cancelGas: 98992000, enrolGas: 255404800, admitGas: 159765600}, &drwaActivationInputs{synthetic: true, gas: 83710350, total: 2, ordinary: 1, protected: 1, acknowledgeGas: 87900800}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			node := load(t, true, tc.body)
			baseline := load(t, true, "")
			before := baseline.pcf.drwaConfigurationCandidate
			after := node.pcf.drwaConfigurationCandidate
			beforeEpochs, beforeRounds := before.ActivationInventory()
			afterEpochs, afterRounds := after.ActivationInventory()
			require.Equal(t, beforeEpochs, afterEpochs)
			require.Equal(t, beforeRounds, afterRounds)
			require.Equal(t, before.EnforcementEpoch(), after.EnforcementEpoch())
			require.Equal(t, baseline.pcf.drwaInitialProgrammeStartup.Limits, node.pcf.drwaInitialProgrammeStartup.Limits)
			require.Equal(t, baseline.pcf.drwaInitialProgrammeStartup.Minimum, node.pcf.drwaInitialProgrammeStartup.Minimum)
			require.Equal(t, tc.registration, node.pcf.drwaRegistrationIngressInputs)
			require.Equal(t, tc.activation, node.pcf.drwaActivationInputs)
			require.NoError(t, node.pcf.installDRWARegistrationIngress(node.owner))
			require.NotNil(t, node.pcf.DRWARegistrationIngress())
			node.pcf.coreData.(*factoryMock.CoreComponentsMock).FieldsSizeCheckerField = qualF2R1SizeChecker(t, node.pcf)
			owners := qualSP238Owners(t, node)
			limits := &node.pcf.drwaInitialProgrammeStartup.Limits
			limits.FieldBytes, limits.RoleBytes, limits.Members = 2048, 64, 8
			// The decided control fence cannot be installed on a node with
			// incomplete native control owners; no partial setup owner survives.
			require.Error(t, node.pcf.installDRWASetupOperations(node.owner, owners))
			require.Nil(t, node.pcf.drwaSetupOrigin)
			require.Nil(t, node.pcf.drwaSetupOperations)
			qualSP238BindBootstrapReadiness(t, node, owners)
			headers, err := drwaHeaderTimeSource(node.hook, node.user)
			require.NoError(t, err)
			node.pcf.drwaMetaHeaderTime.source = headers
			require.NoError(t, node.pcf.installDRWAProgrammeAuthorityInstallation(owners))
			require.ErrorIs(t, node.pcf.installDRWAProgrammeAuthorityInstallation(owners), drwa.ErrRegistrationDriver)
			require.NoError(t, node.pcf.installDRWAActivationIngress(node.owner, owners))
			// Loss of either native provider at construction refuses the
			// installation, before a setup lease or observer is published.
			coreMock := node.pcf.coreData.(*factoryMock.CoreComponentsMock)
			m := coreMock.IntMarsh
			coreMock.IntMarsh = nil
			require.Error(t, node.pcf.installDRWASetupOperations(node.owner, owners))
			require.Nil(t, node.pcf.drwaSetupOrigin)
			require.Nil(t, node.pcf.drwaSetupOperations)
			coreMock.IntMarsh = m
			accumulator := owners.openEffects
			owners.openEffects = nil
			require.ErrorIs(t, node.pcf.installDRWASetupOperations(node.owner, owners), drwa.ErrSetupAdminState)
			require.Nil(t, node.pcf.drwaSetupOrigin)
			require.Nil(t, node.pcf.drwaSetupOperations)
			owners.openEffects = accumulator
			require.NoError(t, node.pcf.installDRWASetupOperations(node.owner, owners))
			require.NotNil(t, node.pcf.drwaSetupOrigin)
			// The classified factory binds the original emergency class registry.
			// Without a registered class it must not accept a detached reader.
			require.ErrorIs(t, node.pcf.drwaSetupOperations.SetEmergencyHead(&qualSP238SEmergencyStub{}), drwa.ErrSetupTransition)
			require.ErrorIs(t, node.pcf.drwaSetupOperations.SetOpenFenceVerifier(&qualSP238SFencesStub{}), drwa.ErrSetupOpenFence)
			// The actual presenter owns every phase enabled by this exact
			// origin, including the decided pre-seal and OPEN confirmations.
			presenter := owners.DRWAPhaseAcknowledgements()
			require.NotNil(t, presenter)
			roster := node.pcf.drwaSetupOrigin.EnabledPhaseNames()
			require.Equal(t, []string{"SETUP_READY_ACK", drwa.SetupPreSealAdminPhase, "SETUP_SEALED", "DRWAQuiescenceAck", "OPEN"}, roster)
			for _, phase := range roster {
				source, phaseCheck, phaseErr := node.pcf.drwaSetupOrigin.Phase(phase)
				require.NoError(t, phaseErr)
				require.Error(t, presenter.SetPhase(drwa.ConvergenceFamilySetup, phase, source, phaseCheck), phase)
			}
			// The native verifier is installed, but no canonical readiness/admin
			// evidence exists for this token.
			_, err = node.pcf.drwaSetupOrigin.OpenPhase(&vmcommon.VMOutput{}, []byte("TOKEN-abcdef"), drwa.SetupPreSealAdminPhase, tc.activation.acknowledgeGas)
			require.Error(t, err)
			drive := func(*vmcommon.ContractCallInput, uint64) (*vmcommon.VMOutput, uint64, error) { return nil, 0, nil }
			require.ErrorIs(t, node.owner.SetDriverOperation(drwa.PhaseAcknowledgeFunctionName, drive), drwa.ErrInvalidRegistryRegistration)
			noop := func(drwa.LeaseOperationCall) (*vmcommon.VMOutput, error) { return nil, nil }
			for _, operation := range []string{drwa.AdmissionWithdrawalFunctionName, drwa.IntentCancellationFunctionName, drwa.ProgrammeEnrolmentFunctionName, drwa.AdmissionDecisionFunctionName, vm.DRWAActivationFunction} {
				require.ErrorIs(t, node.owner.SetLeaseOperation(operation, noop), drwa.ErrInvalidRegistryRegistration, operation)
			}
		})
	}
	t.Run("actual proposal ordinary", func(t *testing.T) {
		node := load(t, false, string(proposal))
		require.Nil(t, node.pcf.drwaRegistrationIngressInputs)
		require.Nil(t, node.pcf.drwaActivationInputs)
	})
}

// A classified shard establishes explicit holder history in the same native
// registration-delta journal. Ordinary and unprofiled classified shards
// do not acquire the additional synthetic construction.
func TestQualF1SyntheticPreSealShardWiring(t *testing.T) {
	for _, synthetic := range []bool{false, true} {
		n := qualSP238SShardNode(t, true, func(p *processComponentsFactory) {
			p.drwaActivationInputs = &drwaActivationInputs{synthetic: synthetic, gas: 17}
		})
		require.NoError(t, n.handler.BeginExecution())
		token := []byte(qualSP222Fresh)
		delta := qualSP237Seal(token, make([]byte, 8), make([]byte, 8))
		delta.Function = drwa.RegistryDeltaFunctionName
		_, err := n.hook.ProcessBuiltInFunction(delta)
		require.NoError(t, err)
		key := append([]byte(core.ProtectedKeyPrefix+"DRWA@setupRoleHistory@"), token...)
		if synthetic {
			require.NotEmpty(t, qualSP237Value(t, n, key))
		} else {
			require.Empty(t, qualSP237Value(t, n, key))
		}
	}
}

// Change one construction dependency at the boundary between owner
// installation and cross-owner binding. The factory must refuse inconsistent
// shard identities rather than publish a split registry/role history owner.
type f1PreSealBindingFault struct {
	vmcommon.BuiltInFunctionContainer
	coordinator *testscommon.ShardsCoordinatorMock
}

func (f *f1PreSealBindingFault) Add(name string, builtin vmcommon.BuiltinFunction) error {
	if err := f.BuiltInFunctionContainer.Add(name, builtin); err != nil {
		return err
	}
	if name == drwa.SetupPhaseFunctionName {
		f.coordinator.CurrentShard = 1
	}
	return nil
}
func TestQualF1SyntheticPreSealShardRejectsSplitBinding(t *testing.T) {
	store := qualSP225ShardStore(t, bytes.Repeat([]byte{1}, 32))
	p := qualSP225Factory(t, 0, true, store, integrationtests.CreateInMemoryShardAccountsDB())
	qualSP224SupernovaFrom12(p)
	p.drwaActivationInputs = &drwaActivationInputs{synthetic: true, gas: 17}
	coordinator := p.bootstrapComponents.ShardCoordinator().(*testscommon.ShardsCoordinatorMock)
	builtIns := qualSP225BuiltIns(t, p, store)
	faulty := &f1PreSealBindingFault{BuiltInFunctionContainer: builtIns.BuiltInFunctionContainer(), coordinator: coordinator}
	root, err := store.RootHash()
	require.NoError(t, err)
	journal := store.JournalLen()
	handler, err := p.installDRWAShardRegistry(store, faulty)
	require.ErrorIs(t, err, drwa.ErrSetupAdminState)
	require.Nil(t, handler)
	require.Nil(t, p.drwaShardRegistrySource)
	after, err := store.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after)
	require.Equal(t, journal, store.JournalLen())
}

type x55OccupiedAdminBinding struct {
	vmcommon.BuiltInFunctionContainer
}

func (f *x55OccupiedAdminBinding) Add(name string, builtin vmcommon.BuiltinFunction) error {
	if name == drwa.AdminEffectFunctionName {
		if err := builtin.(*drwa.AdminEffectFunction).SetBindingSource(&x55RefusingAdminBinding{}); err != nil {
			return err
		}
	}
	return f.BuiltInFunctionContainer.Add(name, builtin)
}

type x55RefusingAdminBinding struct{}

func (*x55RefusingAdminBinding) IsInterfaceNil() bool { return false }
func (*x55RefusingAdminBinding) VerifyAdminEffect(drwa.AdminEffect) error {
	return drwa.ErrInvalidAdminEffect
}

// SYNTHETIC — localnet only; does not satisfy any authentic-source requirement (entry 296).
// A destination whose binding was occupied during the installed built-in
// registration cannot silently replace it with the current CEB owner.
func TestX55FactoryCurrentAdminBindingRejectsOccupiedDestination(t *testing.T) {
	store := qualSP225ShardStore(t, bytes.Repeat([]byte{1}, 32))
	pcf := qualSP225Factory(t, 0, true, store, integrationtests.CreateInMemoryShardAccountsDB())
	qualSP224SupernovaFrom12(pcf)
	pcf.drwaActivationInputs = &drwaActivationInputs{synthetic: true, gas: 17}
	builtIns := qualSP225BuiltIns(t, pcf, store)
	faulty := &x55OccupiedAdminBinding{BuiltInFunctionContainer: builtIns.BuiltInFunctionContainer()}
	root, err := store.RootHash()
	require.NoError(t, err)
	journal := store.JournalLen()
	handler, err := pcf.installDRWAShardRegistry(store, faulty)
	require.ErrorIs(t, err, drwa.ErrInvalidAdminEffect)
	require.Nil(t, handler)
	require.Nil(t, pcf.drwaShardRegistrySource)
	require.Nil(t, pcf.drwaAdminEffectDestination)
	after, err := store.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after)
	require.Equal(t, journal, store.JournalLen())
}

type x55FactoryNameFault struct {
	vmcommon.BuiltInFunctionContainer
	name  string
	cause error
}

func (f *x55FactoryNameFault) Add(name string, builtin vmcommon.BuiltinFunction) error {
	if name == f.name {
		return f.cause
	}
	return f.BuiltInFunctionContainer.Add(name, builtin)
}

// The existing built-in container is the installation fault seam. If setup
// phase or initial supply registration fails, no partial registry owner is
// published and no account state is written.
func TestX55FactoryCurrentAdminBindingStopsOnUpstreamNameFaults(t *testing.T) {
	for _, name := range []string{drwa.SetupPhaseFunctionName, drwa.NativeInitialSupplyFunctionName} {
		t.Run(name, func(t *testing.T) {
			store := qualSP225ShardStore(t, bytes.Repeat([]byte{1}, 32))
			pcf := qualSP225Factory(t, 0, true, store, integrationtests.CreateInMemoryShardAccountsDB())
			qualSP224SupernovaFrom12(pcf)
			pcf.drwaActivationInputs = &drwaActivationInputs{synthetic: true, gas: 17}
			builtIns := qualSP225BuiltIns(t, pcf, store)
			injected := errors.New("synthetic built-in registration fault")
			faulty := &x55FactoryNameFault{BuiltInFunctionContainer: builtIns.BuiltInFunctionContainer(), name: name, cause: injected}
			root, err := store.RootHash()
			require.NoError(t, err)
			journal := store.JournalLen()
			handler, err := pcf.installDRWAShardRegistry(store, faulty)
			require.ErrorIs(t, err, injected)
			require.Nil(t, handler)
			require.Nil(t, pcf.drwaShardRegistrySource)
			require.Nil(t, pcf.drwaAdminEffectDestination)
			after, err := store.RootHash()
			require.NoError(t, err)
			require.Equal(t, root, after)
			require.Equal(t, journal, store.JournalLen())
		})
	}
}
