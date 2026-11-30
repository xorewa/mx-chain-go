package processing

import (
	"testing"

	errorsMx "github.com/multiversx/mx-chain-go/errors"
	factoryMock "github.com/multiversx/mx-chain-go/factory/mock"
	"github.com/multiversx/mx-chain-go/testscommon"
	drMock "github.com/multiversx/mx-chain-go/testscommon/dataRetriever"
	"github.com/multiversx/mx-chain-go/testscommon/shardingMocks"
	"github.com/stretchr/testify/require"
)

// Configuration-only presence diagnostics before initialization. No
// factory creation, node start, VM, transaction or consensus operation.
func TestQualSP218Z4Broad6OrdinaryClockAndEpochConfigurationDiagnostics(t *testing.T) {
	cases := []struct {
		name string
		omit func(*processComponents)
		want error
	}{
		{"round clock", func(c *processComponents) { c.roundHandler = nil }, errorsMx.ErrNilRoundHandler},
		{"epoch trigger", func(c *processComponents) { c.epochStartTrigger = nil }, errorsMx.ErrNilEpochStartTrigger},
		{"epoch notifier", func(c *processComponents) { c.epochStartNotifier = nil }, errorsMx.ErrNilEpochStartNotifier},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			components := &processComponents{
				nodesCoordinator:                 &shardingMocks.NodesCoordinatorMock{},
				shardCoordinator:                 &testscommon.ShardsCoordinatorMock{},
				mainInterceptorsContainer:        &testscommon.InterceptorsContainerStub{},
				fullArchiveInterceptorsContainer: &testscommon.InterceptorsContainerStub{},
				resolversContainer:               &drMock.ResolversContainerStub{},
				requestersFinder:                 &drMock.RequestersFinderStub{},
				roundHandler:                     &testscommon.RoundHandlerMock{},
				epochStartTrigger:                &testscommon.EpochStartTriggerStub{},
				epochStartNotifier:               &factoryMock.EpochStartNotifierStub{},
			}
			tt.omit(components)
			managed := &managedProcessComponents{processComponents: components}
			require.ErrorIs(t, managed.CheckSubcomponents(), tt.want)
		})
	}
}
