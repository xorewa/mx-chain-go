package processing

import (
	"crypto/sha256"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/config"
	factoryCore "github.com/multiversx/mx-chain-go/factory/core"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/state"
)

type x15C7SyntheticFactorySources struct {
	DRWAC7NativeSources
	decision error
	calls    int
}

func (s *x15C7SyntheticFactorySources) VerifyC7Appointment(startup *config.DRWAInitialProgrammeStartup) error {
	s.calls++
	startup.Persisted = true
	return s.decision
}

func (s *x15C7SyntheticFactorySources) C7MetachainInception(*drwa.SetupOperations) (drwa.NativeSetupInceptionLeaseOwner, error) {
	return nil, drwa.ErrSetupOpenFence
}

func (s *x15C7SyntheticFactorySources) C7ShardEffectivity(uint32, state.AccountsAdapter) (drwa.RootEffectivityReader, error) {
	return nil, drwa.ErrRootEffectivity
}

func (s *x15C7SyntheticFactorySources) IsInterfaceNil() bool { return s == nil }

func TestQualX15C7FactoryRequiresAppointedNativeSources(t *testing.T) {
	const selected = "DRWAEnforcementEnableEpoch = 12\n[DRWASyntheticLifecycle]\n" +
		"ClassifiedSyntheticQualification = true\nRequireC7Inception = true\n" +
		"MaxCertificateValidityMilliseconds = 100\nActivationGas = 1\n" +
		"ActionTotalCapacity = 4\nActionOrdinaryCapacity = 2\nActionProtectedCapacity = 2\n"
	path := filepath.Join(t.TempDir(), "c7.toml")
	require.NoError(t, os.WriteFile(path, []byte(selected), 0600))
	candidate, err := factoryCore.NewDRWAConfigurationCandidateFromPinnedOverlay(
		qualS1EffectiveConfigs(t), path, sha256.Sum256([]byte(selected)), int64(len(selected)),
		factoryCore.DRWAConfigurationSupport{RelayedV3: true})
	require.NoError(t, err)
	node := qualSP238IngressNode(t, true)
	node.pcf.drwaConfigurationCandidate = candidate
	node.pcf.configureDRWASyntheticLifecycle()

	startup := node.pcf.drwaInitialProgrammeStartup
	node.pcf.drwaInitialProgrammeStartup = nil
	require.ErrorContains(t, node.pcf.admitDRWAC7Sources(nil), "authenticated initial-programme startup record unavailable")
	node.pcf.drwaInitialProgrammeStartup = startup
	gas := node.pcf.drwaActivationInputs.gas
	node.pcf.drwaActivationInputs.gas = 0
	require.ErrorContains(t, node.pcf.admitDRWAC7Sources(nil), "selected activation GAS and capacities unavailable")
	node.pcf.drwaActivationInputs.gas = gas
	missing := node.pcf.admitDRWAC7Sources(nil)
	require.ErrorIs(t, missing, drwa.ErrNativeC7Binding)
	require.True(t, strings.Contains(missing.Error(), "appointed F09-16 custody and F09-18 native evidence supplier unavailable"))
	var absent *x15C7SyntheticFactorySources
	require.ErrorIs(t, node.pcf.admitDRWAC7Sources(absent), drwa.ErrNativeC7Binding)
	sources := &x15C7SyntheticFactorySources{decision: drwa.ErrRootEffectivity}
	require.ErrorIs(t, node.pcf.admitDRWAC7Sources(sources), drwa.ErrRootEffectivity)
	require.Nil(t, node.pcf.drwaC7Sources)
	sources.decision = nil
	require.NoError(t, node.pcf.admitDRWAC7Sources(sources))
	require.Equal(t, 2, sources.calls)
	require.False(t, node.pcf.drwaInitialProgrammeStartup.Persisted)
	require.ErrorIs(t, node.pcf.bindDRWAC7Metachain(nil), drwa.ErrNativeC7Binding)
	require.ErrorIs(t, node.pcf.bindDRWAC7Shard(nil, node.pcf.state.AccountsAdapter()), drwa.ErrRootEffectivity)

	ordinary := &processComponentsFactory{}
	require.NoError(t, ordinary.admitDRWAC7Sources(nil))
	require.ErrorIs(t, ordinary.admitDRWAC7Sources(sources), drwa.ErrNativeC7Binding)
}
