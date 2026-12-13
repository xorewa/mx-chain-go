package node_test

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-go/api/shared"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/facade"
	"github.com/multiversx/mx-chain-go/factory/api"
	"github.com/multiversx/mx-chain-go/factory/bootstrap"
	factoryMock "github.com/multiversx/mx-chain-go/factory/mock"
	"github.com/multiversx/mx-chain-go/node"
	"github.com/multiversx/mx-chain-go/process/sync/disabled"
	"github.com/multiversx/mx-chain-go/testscommon"
	apiMock "github.com/multiversx/mx-chain-go/testscommon/api"
	componentsMock "github.com/multiversx/mx-chain-go/testscommon/components"
	"github.com/multiversx/mx-chain-go/testscommon/mainFactoryMocks"
	"github.com/stretchr/testify/require"
)

func TestX50OriginalFacadeUpdateFailureReturnsCloser(t *testing.T) {
	coordinator := factoryMock.NewMultiShardsCoordinatorMock(1)
	core := componentsMock.GetCoreComponents()
	crypto := componentsMock.GetCryptoComponents(core)
	network := componentsMock.GetNetworkComponents(crypto)
	dataComponents := componentsMock.GetDataComponents(core, coordinator)
	statusCore := componentsMock.GetStatusCoreComponents()
	stateComponents := componentsMock.GetStateComponents(core, statusCore)
	processComponents := componentsMock.GetProcessComponents(coordinator, core, network, dataComponents, crypto, stateComponents)
	bootstrapFactory, err := bootstrap.NewBootstrapComponentsFactory(componentsMock.GetBootStrapFactoryArgs())
	require.NoError(t, err)
	bootstrapComponents, err := bootstrap.NewManagedBootstrapComponents(bootstrapFactory)
	require.NoError(t, err)
	require.NoError(t, bootstrapComponents.Create())
	for _, component := range []any{processComponents, stateComponents, dataComponents, network, crypto, statusCore, core, bootstrapComponents} {
		if closer, ok := component.(interface{ Close() error }); ok {
			t.Cleanup(func() { require.NoError(t, closer.Close()) })
		}
	}

	general := componentsMock.GetGeneralConfig()
	economics := testscommon.GetEconomicsConfig()
	gasSchedule, err := common.LoadGasScheduleConfig("../cmd/node/config/gasSchedules/gasScheduleV1.toml")
	require.NoError(t, err)
	args := &api.ApiResolverArgs{
		Configs: &config.Configs{
			GeneralConfig: &general, EpochConfig: &config.EpochConfig{}, EconomicsConfig: &economics,
			FlagsConfig: &config.ContextFlagsConfig{}, ApiRoutesConfig: &config.ApiRoutesConfig{APIPackages: map[string]config.APIPackageConfig{"node": {}}},
			ImportDbConfig: &config.ImportDbConfig{}, DRWAInitialProgrammeStartup: &config.DRWAInitialProgrammeStartup{},
		},
		CoreComponents: core, CryptoComponents: crypto, DataComponents: dataComponents,
		StateComponents: stateComponents, ProcessComponents: processComponents,
		BootstrapComponents: bootstrapComponents, StatusCoreComponents: statusCore,
		GasScheduleNotifier: &testscommon.GasScheduleNotifierMock{GasSchedule: gasSchedule}, Bootstrapper: disabled.NewDisabledBootstrapper(),
		StatusComponents: &mainFactoryMocks.StatusComponentsStub{ManagedPeersMonitorField: &testscommon.ManagedPeersMonitorStub{}},
	}
	cause := errors.New("facade update refused")
	server := &apiMock.UpgradeableHttpServerHandlerStub{UpdateFacadeCalled: func(_ shared.FacadeHandler) error { return cause }}
	closer, err := node.X50CreateApiFacade(args, server)
	require.ErrorIs(t, err, cause)
	require.NotNil(t, closer)
	require.NoError(t, closer.Close())

	args.Configs.GeneralConfig.WebServerAntiflood.WebServerAntifloodEnabled = true
	args.Configs.GeneralConfig.WebServerAntiflood.SimultaneousRequests = 0
	updateCalled := false
	server.UpdateFacadeCalled = func(_ shared.FacadeHandler) error {
		updateCalled = true
		return nil
	}
	closer, err = node.X50CreateApiFacade(args, server)
	require.ErrorIs(t, err, facade.ErrInvalidValue)
	require.ErrorContains(t, err, "while creating NodeFacade")
	require.NotNil(t, closer)
	require.False(t, updateCalled)
	require.NoError(t, closer.Close())

	args.Configs.DRWAInitialProgrammeStartup.Persisted = true
	closer, err = node.X50CreateApiFacade(args, server)
	require.ErrorIs(t, err, facade.ErrInvalidValue)
	require.ErrorContains(t, err, "while creating NodeFacade")
	require.Nil(t, closer)
	require.False(t, updateCalled)
}
