package processing

import (
	"bytes"
	"crypto/sha256"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	factoryCore "github.com/multiversx/mx-chain-go/factory/core"
	factoryMock "github.com/multiversx/mx-chain-go/factory/mock"
	"github.com/multiversx/mx-chain-go/process/drwa"
)

// F09 23E: the classified metachain setup installation binds the native
// pre-OPEN value-history owner over the native administrative origin's own
// accumulator. The factory registers no original emergency class, so the
// complete inventory stays uninstalled and OPEN remains refused. Synthetic
// fixture values only; no authentic history (23S) is established.
func TestQualClaudeF0923EFactoryBindsNativeValueHistory(t *testing.T) {
	// These small values are test fixtures, not admitted profile values.
	const body = "[DRWASyntheticLifecycle]\nClassifiedSyntheticQualification = true\nMaxCertificateValidityMilliseconds = 100\n" +
		"IntentGas = 11\nAuthorityInstallationGas = 12\nAdmissionWithdrawalGas = 13\nIntentCancellationGas = 14\nProgrammeEnrolmentGas = 15\nIssuerAdmissionGas = 16\nPhaseAcknowledgementGas = 18\n" +
		"ActivationGas = 17\nActionTotalCapacity = 4\nActionOrdinaryCapacity = 2\nActionProtectedCapacity = 2\n"
	install := func(t *testing.T, classified bool) (*qualSP225Node, *drwaMetaFinalityImport) {
		t.Helper()
		node := qualSP238IngressNode(t, true)
		raw := []byte("DRWAEnforcementEnableEpoch = 12\n" + body)
		pin := sha256.Sum256(raw)
		path := filepath.Join(t.TempDir(), "drwa.toml")
		require.NoError(t, os.WriteFile(path, raw, 0600))
		candidate, err := factoryCore.NewDRWAConfigurationCandidateFromPinnedOverlay(qualS1EffectiveConfigs(t), path, pin, int64(len(raw)), factoryCore.DRWAConfigurationSupport{ProcessorV1: true, RelayedV3: true})
		require.NoError(t, err)
		node.pcf.drwaConfigurationCandidate = candidate
		node.pcf.configureDRWASyntheticLifecycle()
		require.NotNil(t, node.pcf.drwaActivationInputs)
		if !classified {
			node.pcf.drwaActivationInputs.synthetic = false
		}
		require.NoError(t, node.pcf.installDRWARegistrationIngress(node.owner))
		node.pcf.coreData.(*factoryMock.CoreComponentsMock).FieldsSizeCheckerField = qualF2R1SizeChecker(t, node.pcf)
		owners := qualSP238Owners(t, node)
		limits := &node.pcf.drwaInitialProgrammeStartup.Limits
		limits.FieldBytes, limits.RoleBytes, limits.Members = 2048, 64, 8
		if classified {
			qualSP238BindBootstrapReadiness(t, node, owners)
			headers, err := drwaHeaderTimeSource(node.hook, node.user)
			require.NoError(t, err)
			node.pcf.drwaMetaHeaderTime.source = headers
			require.NoError(t, node.pcf.installDRWAProgrammeAuthorityInstallation(owners))
			require.NoError(t, node.pcf.installDRWAActivationIngress(node.owner, owners))
		}
		require.NoError(t, node.pcf.installDRWASetupOperations(node.owner, owners))
		require.NotNil(t, node.pcf.drwaSetupOperations)
		return node, owners
	}
	refuse := func(t *testing.T, node *qualSP225Node, want error, run func() error) {
		t.Helper()
		root, err := node.user.RootHash()
		require.NoError(t, err)
		root = bytes.Clone(root)
		journal := node.user.JournalLen()
		operations := node.pcf.drwaSetupOperations
		err = run()
		require.ErrorIs(t, err, want)
		require.True(t, err == want, "exact owner refusal")
		after, err := node.user.RootHash()
		require.NoError(t, err)
		require.Equal(t, root, after)
		require.Equal(t, journal, node.user.JournalLen())
		require.Same(t, operations, node.pcf.drwaSetupOperations)
	}
	t.Run("classified metachain", func(t *testing.T) {
		node, owners := install(t, true)
		operations := node.pcf.drwaSetupOperations
		accumulator := owners.DRWAOpenEffects()
		require.NotNil(t, accumulator)
		// The native value owner is already installed, exactly once.
		refuse(t, node, drwa.ErrSetupTransition, func() error {
			return operations.BindNativeSetupValueHistory(accumulator)
		})
		// Without the original emergency class no value owner completes the
		// inventory: OPEN keeps its "no dynamic effect owners" refusal.
		// The sentinel is private to process/drwa. The component test pins
		// the exact identity for both nil and held inventory owners. Use the
		// public nil-owner refusal here to compare that same error instance.
		expected := (*drwa.SetupOperations)(nil).BindNativePreOpenValueInventory(nil)
		require.EqualError(t, expected, "DRWA setup control carrier not complete")
		refuse(t, node, expected, func() error {
			return operations.BindNativePreOpenValueInventory(nil)
		})
	})
	t.Run("unclassified metachain", func(t *testing.T) {
		node, owners := install(t, false)
		// Only the classified path binds native owners; the unclassified
		// setup owner keeps its prior construction.
		refuse(t, node, drwa.ErrSetupTransition, func() error {
			return node.pcf.drwaSetupOperations.BindNativeSetupValueHistory(owners.DRWAOpenEffects())
		})
	})
}
