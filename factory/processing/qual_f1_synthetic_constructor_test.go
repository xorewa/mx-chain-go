package processing_test

import (
	"crypto/sha256"
	"os"
	"reflect"
	"testing"

	factoryCore "github.com/multiversx/mx-chain-go/factory/core"
	processComp "github.com/multiversx/mx-chain-go/factory/processing"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/stretchr/testify/require"
)

// Exercise the real constructor, including its independently pinned startup
// check. Inspect only switch presence without adding production accessors.
func TestQualF1PinnedLifecycleConstructor(t *testing.T) {
	for _, tc := range []struct {
		name, section string
		wantInputs    bool
	}{
		{"absent", "", false},
		{"unclassified", "[DRWASyntheticLifecycle]\nMaxCertificateValidityMilliseconds = 100\n", false},
		{"classified", "[DRWASyntheticLifecycle]\nClassifiedSyntheticQualification = true\nMaxCertificateValidityMilliseconds = 100\n", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := lanetCovConstructorArgs(t)
			raw := []byte("DRWAEnforcementEnableEpoch = 3\n" + tc.section)
			pin := sha256.Sum256(raw)
			require.NoError(t, os.WriteFile(c.args.DRWAConfigurationOverlay, raw, 0600))
			candidate, err := factoryCore.NewDRWAConfigurationCandidateFromPinnedOverlay(c.args.DRWAEffectiveConfigs, c.args.DRWAConfigurationOverlay, pin, int64(len(raw)), factoryCore.DRWAConfigurationSupport{ProcessorV1: true, RelayedV3: true})
			require.NoError(t, err)
			c.args.DRWAResolvedConfiguration = candidate
			c.startup.OverlaySHA256 = pin
			factory, err := processComp.NewProcessComponentsFactory(c.args)
			require.NoError(t, err)
			require.NotNil(t, factory)
			fields := reflect.ValueOf(factory).Elem()
			require.Equal(t, !tc.wantInputs, fields.FieldByName("drwaRegistrationIngressInputs").IsNil())
			require.Equal(t, !tc.wantInputs, fields.FieldByName("drwaActivationInputs").IsNil())
			c.startup.OverlaySHA256[0] ^= 0xff
			factory, err = processComp.NewProcessComponentsFactory(c.args)
			require.ErrorIs(t, err, drwa.ErrDeploymentIdentity)
			require.Nil(t, factory)
		})
	}
}
