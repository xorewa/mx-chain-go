package processing_test

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/config"
	processComp "github.com/multiversx/mx-chain-go/factory/processing"
)

// Owner decision entry 79, point 6, at the factory's own construction: the
// process components factory, given a DRWA configuration overlay (its
// explicit experimental path) over the shipped configuration files, refuses
// to be constructed when the enforcement epoch lies before the epoch at which
// processor version 2 is selected, and is constructed when version 2 is
// selected at that epoch. Without an overlay the factory asks nothing: an
// ordinary node is constructed whatever its processor epoch.
func TestQualSP238ProcessFactoryRefusesEnforcementBeforeProcessorVersionTwo(t *testing.T) {
	const enforcement = 3
	load := func(versionTwoFrom uint32) *config.Configs {
		configDir := filepath.Join("..", "..", "cmd", "node", "config")
		cfg := &config.Configs{}
		var err error
		cfg.GeneralConfig, err = common.LoadMainConfig(filepath.Join(configDir, "config.toml"))
		require.NoError(t, err)
		cfg.EpochConfig, err = common.LoadEpochConfig(filepath.Join(configDir, "enableEpochs.toml"))
		require.NoError(t, err)
		cfg.RoundConfig, err = common.LoadRoundConfig(filepath.Join(configDir, "enableRounds.toml"))
		require.NoError(t, err)
		cfg.EconomicsConfig, err = common.LoadEconomicsConfig(filepath.Join(configDir, "economics.toml"))
		require.NoError(t, err)
		cfg.RatingsConfig, err = common.LoadRatingsConfig(filepath.Join(configDir, "ratings.toml"))
		require.NoError(t, err)
		cfg.EpochConfig.EnableEpochs.SCProcessorV2EnableEpoch = versionTwoFrom
		return cfg
	}
	overlay := filepath.Join(t.TempDir(), "drwa.toml")
	require.NoError(t, os.WriteFile(overlay, []byte(fmt.Sprintf("DRWAEnforcementEnableEpoch = %d\n", enforcement)), 0600))
	for _, versionTwoFrom := range []uint32{enforcement + 1, 1 << 30} {
		args := createMockProcessComponentsFactoryArgs()
		args.DRWAConfigurationOverlay, args.DRWAEffectiveConfigs = overlay, load(versionTwoFrom)
		factory, err := processComp.NewProcessComponentsFactory(args)
		require.EqualError(t, err, fmt.Sprintf("DRWA prerequisite SCProcessorV2Flag is inactive at epoch %d", enforcement), "version 2 from epoch %d", versionTwoFrom)
		require.Nil(t, factory)
	}
	// Ordinary node: no overlay, the same late processor epoch.
	args := createMockProcessComponentsFactoryArgs()
	args.DRWAEffectiveConfigs = load(1 << 30)
	factory, err := processComp.NewProcessComponentsFactory(args)
	require.NoError(t, err)
	require.NotNil(t, factory)
}
