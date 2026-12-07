package processing_test

import (
	"testing"

	"github.com/multiversx/mx-chain-go/factory/mock"
	processComp "github.com/multiversx/mx-chain-go/factory/processing"
	"github.com/multiversx/mx-chain-go/testscommon/components"
	"github.com/stretchr/testify/require"
)

func TestQualD16OrdinaryProcessingFactoryLifecycle(t *testing.T) {
	// Reuse the upstream standard-shard component fixture. Neither an
	// initial programme nor a qualification transport is selected.
	args := components.GetProcessComponentsFactoryArgs(mock.NewMultiShardsCoordinatorMock(2))
	values := []interface{}{args.BootstrapComponents, args.StatusComponents, args.StatusCoreComponents, args.State, args.Data, args.Network, args.Crypto, args.CoreData}
	t.Cleanup(func() {
		for _, value := range values {
			if closer, ok := value.(interface{ Close() error }); ok {
				require.NoError(t, closer.Close())
			}
		}
	})
	require.Nil(t, args.DRWAInitialProgrammeStartup)
	require.Nil(t, args.D16QualificationTransport)
	factory, err := processComp.NewProcessComponentsFactory(args)
	require.NoError(t, err)
	managed, err := processComp.NewManagedProcessComponents(factory)
	require.NoError(t, err)
	require.Nil(t, managed.D16RetainedACKEvidence())
	require.NoError(t, managed.Create())
	t.Cleanup(func() { require.NoError(t, managed.Close()) })
	require.NotNil(t, managed.EpochStartTrigger())
	require.Nil(t, managed.D16RetainedACKEvidence(), "ordinary processing still has no qualification retention")
	require.NoError(t, managed.Close())
	require.Nil(t, managed.D16RetainedACKEvidence())
}
