package processing

import (
	"testing"

	consensusMock "github.com/multiversx/mx-chain-go/consensus/mock"
	epochMock "github.com/multiversx/mx-chain-go/dataRetriever/mock"
	errorsMx "github.com/multiversx/mx-chain-go/errors"
	"github.com/multiversx/mx-chain-go/factory/disabled"
	factoryMock "github.com/multiversx/mx-chain-go/factory/mock"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/aotStubs"
	consensusStub "github.com/multiversx/mx-chain-go/testscommon/consensus"
	drMock "github.com/multiversx/mx-chain-go/testscommon/dataRetriever"
	"github.com/multiversx/mx-chain-go/testscommon/p2pmocks"
	"github.com/multiversx/mx-chain-go/testscommon/processMocks"
	"github.com/multiversx/mx-chain-go/testscommon/shardingMocks"
	"github.com/multiversx/mx-chain-go/testscommon/stakingcommon"
	"github.com/multiversx/mx-chain-go/testscommon/txsSenderMock"
	"github.com/stretchr/testify/require"
)

// The native processor's readiness check distinguishes missing ordinary
// transaction routing infrastructure before publishing the component set.
func TestQualF3StdOrdinaryRoutingReadiness(t *testing.T) {
	cases := []struct {
		name    string
		omit    func(*processComponents)
		want    error
		message string
	}{
		{"nodes", func(c *processComponents) { c.nodesCoordinator = nil }, errorsMx.ErrNilNodesCoordinator, ""},
		{"shard", func(c *processComponents) { c.shardCoordinator = nil }, errorsMx.ErrNilShardCoordinator, ""},
		{"main interceptors", func(c *processComponents) { c.mainInterceptorsContainer = nil }, errorsMx.ErrNilInterceptorsContainer, "main network"},
		{"archive interceptors", func(c *processComponents) { c.fullArchiveInterceptorsContainer = nil }, errorsMx.ErrNilInterceptorsContainer, "full archive network"},
		{"resolvers", func(c *processComponents) { c.resolversContainer = nil }, errorsMx.ErrNilResolversContainer, ""},
		{"requesters", func(c *processComponents) { c.requestersFinder = nil }, errorsMx.ErrNilRequestersFinder, ""},
		{"fork detector", func(c *processComponents) { c.forkDetector = nil }, errorsMx.ErrNilForkDetector, ""},
		{"blockProcessor", func(c *processComponents) { c.blockProcessor = nil }, errorsMx.ErrNilBlockProcessor, ""},
		{"executionManager", func(c *processComponents) { c.executionManager = nil }, errorsMx.ErrNilExecutionManager, ""},
		{"blackListHandler", func(c *processComponents) { c.blackListHandler = nil }, errorsMx.ErrNilBlackListHandler, ""},
		{"bootStorer", func(c *processComponents) { c.bootStorer = nil }, errorsMx.ErrNilBootStorer, ""},
		{"headerSigVerifier", func(c *processComponents) { c.headerSigVerifier = nil }, errorsMx.ErrNilHeaderSigVerifier, ""},
		{"headerIntegrityVerifier", func(c *processComponents) { c.headerIntegrityVerifier = nil }, errorsMx.ErrNilHeaderIntegrityVerifier, ""},
		{"validatorsStatistics", func(c *processComponents) { c.validatorsStatistics = nil }, errorsMx.ErrNilValidatorsStatistics, ""},
		{"validatorsProvider", func(c *processComponents) { c.validatorsProvider = nil }, errorsMx.ErrNilValidatorsProvider, ""},
		{"blockTracker", func(c *processComponents) { c.blockTracker = nil }, errorsMx.ErrNilBlockTracker, ""},
		{"pendingMiniBlocksHandler", func(c *processComponents) { c.pendingMiniBlocksHandler = nil }, errorsMx.ErrNilPendingMiniBlocksHandler, ""},
		{"requestHandler", func(c *processComponents) { c.requestHandler = nil }, errorsMx.ErrNilRequestHandler, ""},
		{"txLogsProcessor", func(c *processComponents) { c.txLogsProcessor = nil }, errorsMx.ErrNilTxLogsProcessor, ""},
		{"headerConstructionValidator", func(c *processComponents) { c.headerConstructionValidator = nil }, errorsMx.ErrNilHeaderConstructionValidator, ""},
		{"mainPeerShardMapper", func(c *processComponents) { c.mainPeerShardMapper = nil }, errorsMx.ErrNilPeerShardMapper, "for main"},
		{"fullArchivePeerShardMapper", func(c *processComponents) { c.fullArchivePeerShardMapper = nil }, errorsMx.ErrNilPeerShardMapper, "for full archive"},
		{"fallbackHeaderValidator", func(c *processComponents) { c.fallbackHeaderValidator = nil }, errorsMx.ErrNilFallbackHeaderValidator, ""},
		{"nodeRedundancyHandler", func(c *processComponents) { c.nodeRedundancyHandler = nil }, errorsMx.ErrNilNodeRedundancyHandler, ""},
		{"currentEpochProvider", func(c *processComponents) { c.currentEpochProvider = nil }, errorsMx.ErrNilCurrentEpochProvider, ""},
		{"scheduledTxsExecutionHandler", func(c *processComponents) { c.scheduledTxsExecutionHandler = nil }, errorsMx.ErrNilScheduledTxsExecutionHandler, ""},
		{"txsSender", func(c *processComponents) { c.txsSender = nil }, errorsMx.ErrNilTxsSender, ""},
		{"processedMiniBlocksTracker", func(c *processComponents) { c.processedMiniBlocksTracker = nil }, process.ErrNilProcessedMiniBlocksTracker, ""},
		{"esdtDataStorageForApi", func(c *processComponents) { c.esdtDataStorageForApi = nil }, errorsMx.ErrNilESDTDataStorage, ""},
		{"sentSignaturesTracker", func(c *processComponents) { c.sentSignaturesTracker = nil }, errorsMx.ErrNilSentSignatureTracker, ""},
		{"epochSystemSCProcessor", func(c *processComponents) { c.epochSystemSCProcessor = nil }, errorsMx.ErrNilEpochSystemSCProcessor, ""},
		{"aotSelector", func(c *processComponents) { c.aotSelector = nil }, errorsMx.ErrNilAOTSelector, ""},
		{"transactionProcessor", func(c *processComponents) { c.transactionProcessor = nil }, errorsMx.ErrNilTransactionProcessor, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := &processComponents{
				nodesCoordinator:                 &shardingMocks.NodesCoordinatorMock{},
				shardCoordinator:                 &testscommon.ShardsCoordinatorMock{},
				mainInterceptorsContainer:        &testscommon.InterceptorsContainerStub{},
				fullArchiveInterceptorsContainer: &testscommon.InterceptorsContainerStub{},
				resolversContainer:               &drMock.ResolversContainerStub{},
				requestersFinder:                 &drMock.RequestersFinderStub{},
				roundHandler:                     &testscommon.RoundHandlerMock{},
				epochStartTrigger:                &testscommon.EpochStartTriggerStub{},
				epochStartNotifier:               &factoryMock.EpochStartNotifierStub{},
				forkDetector:                     &factoryMock.ForkDetectorMock{},
				blockProcessor:                   &testscommon.BlockProcessorStub{},
				executionManager:                 &processMocks.ExecutionManagerMock{},
				blackListHandler:                 &testscommon.TimeCacheStub{},
				bootStorer:                       &factoryMock.BootstrapStorerMock{},
				headerSigVerifier:                &consensusStub.HeaderSigVerifierMock{},
				headerIntegrityVerifier:          &factoryMock.HeaderIntegrityVerifierStub{},
				validatorsStatistics:             &testscommon.ValidatorStatisticsProcessorStub{},
				validatorsProvider:               &stakingcommon.ValidatorsProviderStub{},
				blockTracker:                     &factoryMock.BlockTrackerStub{},
				pendingMiniBlocksHandler:         &factoryMock.PendingMiniBlocksHandlerStub{},
				requestHandler:                   &testscommon.RequestHandlerStub{},
				txLogsProcessor:                  &factoryMock.TxLogProcessorMock{},
				headerConstructionValidator:      &factoryMock.HeaderValidatorStub{},
				mainPeerShardMapper:              &p2pmocks.NetworkShardingCollectorStub{},
				fullArchivePeerShardMapper:       &p2pmocks.NetworkShardingCollectorStub{},
				fallbackHeaderValidator:          &testscommon.FallBackHeaderValidatorStub{},
				nodeRedundancyHandler:            &consensusMock.NodeRedundancyHandlerStub{},
				currentEpochProvider:             &epochMock.CurrentNetworkEpochProviderStub{},
				scheduledTxsExecutionHandler:     &testscommon.ScheduledTxsExecutionStub{},
				txsSender:                        &txsSenderMock.TxsSenderHandlerMock{},
				processedMiniBlocksTracker:       &testscommon.ProcessedMiniBlocksTrackerStub{},
				esdtDataStorageForApi:            &testscommon.EsdtStorageHandlerStub{},
				sentSignaturesTracker:            &testscommon.SentSignatureTrackerStub{},
				epochSystemSCProcessor:           &testscommon.EpochStartSystemSCStub{},
				aotSelector:                      &aotStubs.AOTSelectorStub{},
				transactionProcessor:             &disabled.TxProcessor{},
			}
			managed := &managedProcessComponents{processComponents: c}
			require.NoError(t, managed.CheckSubcomponents())
			tc.omit(c)
			err := managed.CheckSubcomponents()
			require.ErrorIs(t, err, tc.want)
			if tc.message != "" {
				require.Contains(t, err.Error(), tc.message)
			}
		})
	}
}
