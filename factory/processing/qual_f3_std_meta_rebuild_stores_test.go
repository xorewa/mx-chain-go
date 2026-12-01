package processing_test

import (
	"bytes"
	"errors"
	"sync"
	"testing"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/factory/mock"
	processComp "github.com/multiversx/mx-chain-go/factory/processing"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/components"
	"github.com/multiversx/mx-chain-go/testscommon/processMocks"
	"github.com/stretchr/testify/require"
)

type f3OrdinaryMetaStoreFault struct {
	dataRetriever.StorageService
	mu      sync.Mutex
	unit    dataRetriever.UnitType
	failure error
	calls   int
}

func (s *f3OrdinaryMetaStoreFault) GetStorer(unit dataRetriever.UnitType) (storage.Storer, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failure != nil && unit == s.unit {
		s.calls++
		return nil, s.failure
	}
	return s.StorageService.GetStorer(unit)
}

// The ordinary metachain processor may be built only while the native result
// stores are accessible. First construct the full ordinary component set,
// then verify a subsequent processor construction propagates storage loss.
func TestQualF3StdOrdinaryMetaProcessorResultStores(t *testing.T) {
	coordinator := mock.NewMultiShardsCoordinatorMock(2)
	coordinator.CurrentShard = common.MetachainShardId
	args := components.GetProcessComponentsFactoryArgs(coordinator)
	coordinator.ComputeIdCalled = func(address []byte) uint32 {
		protocol, err := args.CoreData.AddressPubKeyConverter().Decode(testingProtocolSustainabilityAddress)
		require.NoError(t, err)
		if bytes.Equal(protocol, address) {
			return 0
		}
		return coordinator.CurrentShard
	}
	fundGenesisWallets(t, args)
	t.Cleanup(func() { _ = args.State.Close() })
	fault := &f3OrdinaryMetaStoreFault{StorageService: args.Data.StorageService()}
	args.Data = &f4OrdinaryDataWithStorage{DataComponentsHolder: args.Data, store: fault}
	f, err := processComp.NewProcessComponentsFactory(args)
	require.NoError(t, err)
	created, err := f.Create()
	require.NoError(t, err)
	require.NotNil(t, created)
	t.Cleanup(func() { _ = created.Close() })

	for _, unit := range []dataRetriever.UnitType{dataRetriever.RewardTransactionUnit, dataRetriever.MiniBlockUnit, dataRetriever.UnsignedTransactionUnit} {
		t.Run(unit.String(), func(t *testing.T) {
			failure := errors.New("ordinary result store unavailable")
			fault.mu.Lock()
			fault.unit = unit
			fault.failure = failure
			fault.calls = 0
			fault.mu.Unlock()
			bp, epochProcessor, err := f.NewBlockProcessor(
				&testscommon.RequestHandlerStub{},
				&processMocks.ForkDetectorStub{},
				&mock.EpochStartTriggerStub{},
				&mock.BoostrapStorerStub{},
				&testscommon.ValidatorStatisticsProcessorStub{},
				&mock.HeaderValidatorStub{},
				&mock.BlockTrackerStub{},
				&mock.PendingMiniBlocksHandlerStub{},
				&sync.RWMutex{},
				&testscommon.ScheduledTxsExecutionStub{},
				&testscommon.ProcessedMiniBlocksTrackerStub{},
				&testscommon.ReceiptsRepositoryStub{},
				&testscommon.BlockProcessingCutoffStub{},
				&testscommon.MissingTrieNodesNotifierStub{},
				&testscommon.SentSignatureTrackerStub{},
				&processMocks.ExecutionManagerMock{},
			)
			require.ErrorIs(t, err, failure)
			require.Nil(t, bp)
			require.Nil(t, epochProcessor)
			fault.mu.Lock()
			calls := fault.calls
			fault.failure = nil
			fault.mu.Unlock()
			require.Positive(t, calls)
		})
	}
}
