package node_test

import (
	"testing"

	chainErrors "github.com/multiversx/mx-chain-go/errors"
	"github.com/multiversx/mx-chain-go/node"
	"github.com/stretchr/testify/require"
)

func TestQualD16OrdinaryManagedProcessingLifecycle(t *testing.T) {
	cfg, args := qualOverlayArgs(t)
	cfg.ConfigurationPathsHolder.DRWA = ""
	require.Nil(t, cfg.DRWAInitialProgrammeStartup)
	runner, err := node.NewNodeRunner(cfg)
	require.NoError(t, err)
	created, err := runner.CreateManagedProcessComponents(args.CoreData, args.Crypto, args.Network, args.BootstrapComponents, args.State, args.Data, args.StatusComponents, args.StatusCoreComponents, nil, args.NodesCoordinator)
	// An ordinary missing gas-schedule notifier must be reported by the
	// native processing factory through the managed wrapper, before any
	// processing lifecycle can begin.
	require.ErrorIs(t, err, chainErrors.ErrNilGasSchedule)
	require.ErrorContains(t, err, "NewProcessComponentsFactory failed")
	require.Nil(t, created)
}
