package processing_test

import (
	"crypto/sha256"
	"os"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/enablers"
	"github.com/multiversx/mx-chain-go/common/forking"
	"github.com/multiversx/mx-chain-go/config"
	factoryCore "github.com/multiversx/mx-chain-go/factory/core"
	"github.com/multiversx/mx-chain-go/factory/mock"
	processComp "github.com/multiversx/mx-chain-go/factory/processing"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/stretchr/testify/require"
)

// Lane T coverage (Contract §6): the DRWA guards of NewProcessComponentsFactory
// on 7e8b824dd5 (processComponents.go L271–281, L291–293, L297–299, L308–310).
// Constructor only: no processing component is created and no node starts.
//
// Expected behaviour, fixed first from the constructor's own guard order:
//   - a configured startup (DRWAInitialProgrammeStartup != nil) must carry
//     programmes exactly when it is not persisted, and limits equal to the
//     startup record's; otherwise ErrInitialProgrammeLimits;
//   - a configured startup must carry the resolved candidate of the pinned
//     overlay it names; otherwise ErrDeploymentIdentity;
//   - a resolved candidate without a configured startup is ErrDeploymentIdentity;
//   - with a candidate, the effective configuration objects must be present
//     (ErrDeploymentIdentity), equal to the processing inputs, and the core
//     enable handlers must carry exactly the candidate's activation inventory.
// Each refusal returns a nil factory.

type lanetCovConstructor struct {
	args    processComp.ProcessComponentsFactoryArgs
	startup *config.DRWAInitialProgrammeStartup
	pin     [32]byte
}

func lanetCovConstructorArgs(t *testing.T) *lanetCovConstructor {
	t.Helper()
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

	overlay, err := filepath.Abs(filepath.Join(t.TempDir(), "overlay.toml"))
	require.NoError(t, err)
	raw := []byte("DRWAEnforcementEnableEpoch = 3\n")
	require.NoError(t, os.WriteFile(overlay, raw, 0600))
	pin := sha256.Sum256(raw)

	effective := &config.Configs{GeneralConfig: main, EpochConfig: epochs, RoundConfig: rounds,
		EconomicsConfig: economics, RatingsConfig: ratings}
	candidate, err := factoryCore.NewDRWAConfigurationCandidateFromPinnedOverlay(effective, overlay, pin, int64(len(raw)),
		factoryCore.DRWAConfigurationSupport{ProcessorV1: true, RelayedV3: true})
	require.NoError(t, err)

	limits := drwa.InitialProgrammeLimits{}
	args := createMockProcessComponentsFactoryArgs()
	args.DRWAConfigurationOverlay = overlay
	args.DRWAEffectiveConfigs = effective
	args.DRWAResolvedConfiguration = candidate
	args.DRWAInitialProgrammeLimits = &limits
	args.Config, args.EpochConfig, args.RoundConfig, args.EconomicsConfig = *main, *epochs, *rounds, *economics
	core := args.CoreData.(*mock.CoreComponentsMock)
	epochHandler, err := enablers.NewEnableEpochsHandler(epochs.EnableEpochs, forking.NewGenericEpochNotifier())
	require.NoError(t, err)
	roundHandler, err := enablers.NewEnableRoundsHandler(*rounds, forking.NewGenericRoundNotifier())
	require.NoError(t, err)
	core.EnableEpochsHandlerField, core.EnableRoundsHandlerField = epochHandler, roundHandler

	startup := &config.DRWAInitialProgrammeStartup{OverlaySHA256: pin, Persisted: true, Limits: limits}
	args.DRWAInitialProgrammeStartup = startup
	return &lanetCovConstructor{args: args, startup: startup, pin: pin}
}

func TestQualLanetCovNewProcessComponentsFactoryDRWAGuards(t *testing.T) {
	t.Run("control: a persisted configured startup with its pinned candidate is admitted", func(t *testing.T) {
		c := lanetCovConstructorArgs(t)
		factory, err := processComp.NewProcessComponentsFactory(c.args)
		require.NoError(t, err)
		require.NotNil(t, factory)
	})
	t.Run("a non-persisted configured startup without programmes is refused", func(t *testing.T) {
		c := lanetCovConstructorArgs(t)
		c.startup.Persisted = false
		factory, err := processComp.NewProcessComponentsFactory(c.args)
		require.ErrorIs(t, err, drwa.ErrInitialProgrammeLimits)
		require.Nil(t, factory)
	})
	t.Run("limits that differ from the startup record are refused", func(t *testing.T) {
		c := lanetCovConstructorArgs(t)
		differing := drwa.InitialProgrammeLimits{Files: 1}
		c.args.DRWAInitialProgrammeLimits = &differing
		factory, err := processComp.NewProcessComponentsFactory(c.args)
		require.ErrorIs(t, err, drwa.ErrInitialProgrammeLimits)
		require.Nil(t, factory)
	})
	t.Run("a candidate that does not match the startup's pinned overlay is refused", func(t *testing.T) {
		c := lanetCovConstructorArgs(t)
		c.startup.OverlaySHA256[0] ^= 0xff
		factory, err := processComp.NewProcessComponentsFactory(c.args)
		require.ErrorIs(t, err, drwa.ErrDeploymentIdentity)
		require.Nil(t, factory)
	})
	t.Run("the native history selection must match the effective startup", func(t *testing.T) {
		c := lanetCovConstructorArgs(t)
		c.args.DRWAInitialProgrammeCompanion.NativeHistory = config.DRWANativeHistoryLimits{Bytes: 8192, Entries: 16}
		factory, err := processComp.NewProcessComponentsFactory(c.args)
		require.ErrorIs(t, err, drwa.ErrDeploymentIdentity)
		require.Nil(t, factory)

		c.args.DRWAEffectiveConfigs.DRWAInitialProgrammeCompanion = c.args.DRWAInitialProgrammeCompanion
		factory, err = processComp.NewProcessComponentsFactory(c.args)
		require.NoError(t, err)
		require.NotNil(t, factory)
	})
	t.Run("a configured startup without a resolved candidate is refused", func(t *testing.T) {
		c := lanetCovConstructorArgs(t)
		c.args.DRWAResolvedConfiguration = nil
		factory, err := processComp.NewProcessComponentsFactory(c.args)
		require.ErrorIs(t, err, drwa.ErrDeploymentIdentity)
		require.Nil(t, factory)
	})
	t.Run("a resolved candidate without a configured startup is refused", func(t *testing.T) {
		c := lanetCovConstructorArgs(t)
		c.args.DRWAInitialProgrammeStartup = nil
		factory, err := processComp.NewProcessComponentsFactory(c.args)
		require.ErrorIs(t, err, drwa.ErrDeploymentIdentity)
		require.Nil(t, factory)
	})
	t.Run("a candidate without the effective configuration objects is refused", func(t *testing.T) {
		for _, missing := range []string{"all", "general", "epoch", "round", "economics"} {
			t.Run(missing, func(t *testing.T) {
				c := lanetCovConstructorArgs(t)
				switch missing {
				case "all":
					c.args.DRWAEffectiveConfigs = nil
				case "general":
					c.args.DRWAEffectiveConfigs.GeneralConfig = nil
				case "epoch":
					c.args.DRWAEffectiveConfigs.EpochConfig = nil
				case "round":
					c.args.DRWAEffectiveConfigs.RoundConfig = nil
				case "economics":
					c.args.DRWAEffectiveConfigs.EconomicsConfig = nil
				}
				factory, err := processComp.NewProcessComponentsFactory(c.args)
				require.ErrorIs(t, err, drwa.ErrDeploymentIdentity)
				require.Nil(t, factory)
			})
		}
	})
	t.Run("effective configuration that differs from the processing inputs is refused", func(t *testing.T) {
		c := lanetCovConstructorArgs(t)
		c.args.Config.GeneralSettings.ChainID = c.args.Config.GeneralSettings.ChainID + "-other"
		factory, err := processComp.NewProcessComponentsFactory(c.args)
		require.EqualError(t, err, "DRWA effective inputs do not match processing inputs")
		require.Nil(t, factory)
	})
	t.Run("core enable handlers that differ from the candidate's activation inventory are refused", func(t *testing.T) {
		c := lanetCovConstructorArgs(t)
		other := c.args.DRWAEffectiveConfigs.EpochConfig.EnableEpochs
		other.SupernovaEnableEpoch++
		epochHandler, err := enablers.NewEnableEpochsHandler(other, forking.NewGenericEpochNotifier())
		require.NoError(t, err)
		c.args.CoreData.(*mock.CoreComponentsMock).EnableEpochsHandlerField = epochHandler
		factory, err := processComp.NewProcessComponentsFactory(c.args)
		require.EqualError(t, err, "DRWA effective activation inputs do not match native core handlers")
		require.Nil(t, factory)
	})
}
