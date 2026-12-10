package processing_test

import (
	"sync"
	"testing"

	"github.com/multiversx/mx-chain-go/common/ordering"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/factory/disabled"
	"github.com/multiversx/mx-chain-go/factory/mock"
	processComp "github.com/multiversx/mx-chain-go/factory/processing"
	"github.com/multiversx/mx-chain-go/process/block/preprocess"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/components"
	"github.com/multiversx/mx-chain-go/testscommon/processMocks"
	"github.com/stretchr/testify/require"
)

// Component-only ordinary differential: the actual shard block processor
// factory binds its native processor/coordinator into the actual scheduler.
// The two modes share the existing Lane T local genesis fixture. The portable
// upstream comparator is separate because upstream has no such deployment.
func TestQualBaseO3ConfiguredOrdinarySchedule(t *testing.T) {
	run := func(enabled bool) []byte {
		shards := mock.NewMultiShardsCoordinatorMock(2)
		args := components.GetProcessComponentsFactoryArgs(shards)
		order := ordering.NewOrderedCollection()
		args.TxExecutionOrderHandler = order
		factory, err := processComp.NewProcessComponentsFactory(args)
		require.NoError(t, err)
		pc, err := factory.Create()
		require.NoError(t, err)
		t.Cleanup(func() { _ = pc.Close() })
		store := processComp.QualBaseO3OrdinaryFactoryState(t, factory, enabled)
		storer, err := args.Data.StorageService().GetStorer(dataRetriever.ScheduledSCRsUnit)
		require.NoError(t, err)
		scheduler, err := preprocess.NewScheduledTxsExecution(&disabled.TxProcessor{}, &disabled.TxCoordinator{}, storer,
			args.CoreData.InternalMarshalizer(), args.CoreData.Hasher(), shards, order)
		require.NoError(t, err)
		bp, _, err := factory.NewBlockProcessor(&testscommon.RequestHandlerStub{}, &processMocks.ForkDetectorStub{},
			&mock.EpochStartTriggerStub{}, &mock.BoostrapStorerStub{}, &testscommon.ValidatorStatisticsProcessorStub{}, &mock.HeaderValidatorStub{},
			&mock.BlockTrackerStub{}, &mock.PendingMiniBlocksHandlerStub{}, &sync.RWMutex{}, scheduler,
			&testscommon.ProcessedMiniBlocksTrackerStub{}, &testscommon.ReceiptsRepositoryStub{}, &testscommon.BlockProcessingCutoffStub{},
			&testscommon.MissingTrieNodesNotifierStub{}, &testscommon.SentSignatureTrackerStub{}, &processMocks.ExecutionManagerMock{})
		require.NoError(t, err)
		t.Cleanup(func() { _ = bp.Close() })
		return qualBaseO3OrdinaryScheduledObservation(t, args, shards, store, scheduler, bp, order)
	}
	native, configured := run(false), run(true)
	require.Equal(t, native, configured)
	t.Logf("O3_CONFIGURED_ORDINARY_WIRE %s", configured)
}
