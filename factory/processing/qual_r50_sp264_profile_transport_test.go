package processing_test

import (
	"crypto/sha256"
	"testing"

	"github.com/multiversx/mx-chain-go/config"
	processComp "github.com/multiversx/mx-chain-go/factory/processing"
	"github.com/stretchr/testify/require"
)

// TEST ONLY immutable startup data, with no effectivity or admission claim.
func TestQualR50SP264FactoryProfileTransportBinding(t *testing.T) {
	raw := []byte(`{"params":{"min_timelock":{"TEST":5}}}`)
	pin := sha256.Sum256(raw)
	params, err := config.DecodeDRWAProfileParams(raw, pin)
	require.NoError(t, err)
	t.Run("ordinary missing startup refuses stray params", func(t *testing.T) {
		args := createMockProcessComponentsFactoryArgs()
		args.FlagsConfig.DRWAStartupProfileParams = params
		factory, err := processComp.NewProcessComponentsFactory(args)
		require.ErrorIs(t, err, config.ErrDRWAProfileParams)
		require.Nil(t, factory)
	})
	t.Run("configured wrong pin refuses", func(t *testing.T) {
		c := lanetCovConstructorArgs(t)
		c.startup.Minimum.ProfileDigest = [32]byte{1}
		c.args.FlagsConfig.DRWAStartupProfileParams = params
		factory, err := processComp.NewProcessComponentsFactory(c.args)
		require.ErrorIs(t, err, config.ErrDRWAProfileParams)
		require.Nil(t, factory)
	})
	t.Run("configured matching pin binds", func(t *testing.T) {
		c := lanetCovConstructorArgs(t)
		c.startup.Minimum.ProfileDigest = pin
		c.args.FlagsConfig.DRWAStartupProfileParams = params
		factory, err := processComp.NewProcessComponentsFactory(c.args)
		require.NoError(t, err)
		require.NotNil(t, factory)
	})
}
