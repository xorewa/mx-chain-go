package processing_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/enablers"
	"github.com/multiversx/mx-chain-go/common/forking"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/factory/mock"
	processComp "github.com/multiversx/mx-chain-go/factory/processing"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/stretchr/testify/require"
)

// This is constructor-only configuration plumbing. It uses the existing
// checked-in development TOML fixtures and ordinary core component mocks;
// it neither creates processing components nor starts a node.
func TestQualZ1NominalConstructorConfig(t *testing.T) {
	configDir := filepath.Join("..", "..", "cmd", "node", "config")
	main, err := common.LoadMainConfig(filepath.Join(configDir, "config.toml"))
	require.NoError(t, err)
	epochs, err := common.LoadEpochConfig(filepath.Join(configDir, "enableEpochs.toml"))
	require.NoError(t, err)
	rounds, err := common.LoadRoundConfig(filepath.Join(configDir, "enableRounds.toml"))
	require.NoError(t, err)
	economics, err := common.LoadEconomicsConfig(filepath.Join(configDir, "economics.toml"))
	require.NoError(t, err)
	ratings, err := common.LoadRatingsConfig(filepath.Join(configDir, "ratings.toml"))
	require.NoError(t, err)

	dir := t.TempDir()
	overlay := filepath.Join(dir, "fixture.toml")
	// Same detached development fixture as the existing native-loader test.
	require.NoError(t, os.WriteFile(overlay, []byte("DRWAEnforcementEnableEpoch = 3\n"), 0600))

	newArgs := func(t *testing.T) processComp.ProcessComponentsFactoryArgs {
		t.Helper()
		args := createMockProcessComponentsFactoryArgs()
		args.DRWAConfigurationOverlay = overlay
		args.DRWAEffectiveConfigs = &config.Configs{
			GeneralConfig: main, EpochConfig: epochs, RoundConfig: rounds,
			EconomicsConfig: economics, RatingsConfig: ratings,
		}
		args.Config, args.EpochConfig, args.RoundConfig, args.EconomicsConfig = *main, *epochs, *rounds, *economics
		core := args.CoreData.(*mock.CoreComponentsMock)
		epochHandler, err := enablers.NewEnableEpochsHandler(epochs.EnableEpochs, forking.NewGenericEpochNotifier())
		require.NoError(t, err)
		roundHandler, err := enablers.NewEnableRoundsHandler(*rounds, forking.NewGenericRoundNotifier())
		require.NoError(t, err)
		core.EnableEpochsHandlerField, core.EnableRoundsHandlerField = epochHandler, roundHandler
		return args
	}

	t.Run("valid constructor configuration", func(t *testing.T) {
		factory, err := processComp.NewProcessComponentsFactory(newArgs(t))
		require.NoError(t, err)
		require.NotNil(t, factory)
	})
	t.Run("missing local configuration file", func(t *testing.T) {
		args := newArgs(t)
		args.DRWAConfigurationOverlay = filepath.Join(dir, "absent.toml")
		factory, err := processComp.NewProcessComponentsFactory(args)
		require.Error(t, err)
		require.Nil(t, factory)
	})
	t.Run("missing epoch handler dependency", func(t *testing.T) {
		args := newArgs(t)
		args.CoreData.(*mock.CoreComponentsMock).EnableEpochsHandlerField = nil
		factory, err := processComp.NewProcessComponentsFactory(args)
		require.ErrorIs(t, err, process.ErrNilEnableEpochsHandler)
		require.Nil(t, factory)
	})
	t.Run("missing round handler dependency", func(t *testing.T) {
		args := newArgs(t)
		args.CoreData.(*mock.CoreComponentsMock).EnableRoundsHandlerField = nil
		factory, err := processComp.NewProcessComponentsFactory(args)
		require.ErrorIs(t, err, process.ErrNilEnableRoundsHandler)
		require.Nil(t, factory)
	})
}
