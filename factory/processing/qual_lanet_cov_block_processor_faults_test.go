package processing_test

import (
	"bytes"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/factory/mock"
	processComp "github.com/multiversx/mx-chain-go/factory/processing"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/components"
	"github.com/multiversx/mx-chain-go/testscommon/processMocks"
)

// Lane T coverage (Contract §6), round 2, item 2: one fault per DRWA point of
// newShardBlockProcessor and newMetaBlockProcessor (blockProcessorCreator.go)
// on 11a2f259ab.
//
// The world is the upstream one (components.GetProcessComponentsFactoryArgs,
// fundGenesisWallets and the metachain coordinator of "should work - meta" in
// processComponents_test.go, called, not copied), made a DRWA deployment after
// Create by processComp.LanetCovDeploy: the S1 configuration candidate, the
// installed test nodes' startup limits, Lane H's committed genesis store
// (qualSP225GenesisStore) and a real peer store. Without a fault both block
// processors are constructed.
//
// Expected behaviour, fixed first from each point's own refusal: the
// construction stops at the point, returns the DRWA owner's construction error
// unchanged and returns no block processor.
//   - a second construction on the same factory: the shard registry refuses
//     (drwaShardRegistry.go L24–27, ErrInvalidRegistryDelta) — shard L229–232;
//   - a peer store without rollback status (drwaRollbackStatus.go L29–33,
//     ErrWrongTypeAssertion) — shard L577–579, metachain L1176–1178;
//   - an inverted hardfork round exclusion (common/roundExclusions.go L76–78)
//     refused by the finality import's exclusions — shard L645–648,
//     metachain L1245–1248;
//   - no rounds handler (drwaHeaderTimeEnabledAt L1565–1567,
//     ErrNilEnableRoundsHandler) — metachain L752–755, and the shard's VM
//     factory (createVMFactoryShard L1496–1499);
//   - registration ingress inputs on a node whose startup record has no
//     registration bounds (registrationIngress.go L112–117,
//     ErrRegistrationIngress) — metachain L1252–1254.
//
// With a ready registration ingress (processComp.LanetCovIngressReady: Lane
// S's authority body bounds, the role names of the ingress test node, the
// carrier prices of qualSP279CarrierSchedule added to the node's schedule, the
// ingress and activation inputs of Lane H's lease world) the metachain's block
// processor is constructed with the programme authority installation, the
// activation entry and the setup operations installed. Then:
//   - activation inputs with a price and no class totals: the activation entry
//     refuses (activationIngress.go L66–70, ErrActivationIngress) —
//     metachain L1258–1260;
//   - a record bound over the maximum leaf size (core.MaxLeafSize): the
//     setup origin's root-leaf records refuse (rootLeafRecords.go L24–29,
//     setupOrigin.go L67–70, ErrSetupOrigin) — metachain L1261–1263. Every
//     owner constructed before it accepts that bound.

func lanetCovDeployedFactory(t *testing.T, meta bool) (fault func(string), build func() error) {
	t.Helper()
	shardCoordinator := mock.NewMultiShardsCoordinatorMock(2)
	if meta {
		shardCoordinator.CurrentShard = common.MetachainShardId
	}
	args := components.GetProcessComponentsFactoryArgs(shardCoordinator)
	if meta {
		shardCoordinator.ComputeIdCalled = func(address []byte) uint32 {
			protocolSustainabilityAddr, err := args.CoreData.AddressPubKeyConverter().Decode(testingProtocolSustainabilityAddress)
			require.NoError(t, err)
			if bytes.Equal(protocolSustainabilityAddr, address) {
				return 0
			}
			return shardCoordinator.CurrentShard
		}
		fundGenesisWallets(t, args)
	}
	t.Cleanup(func() { _ = args.State.Close() })
	pcf, err := processComp.NewProcessComponentsFactory(args)
	require.NoError(t, err)
	pc, err := pcf.Create()
	require.NoError(t, err)
	t.Cleanup(func() { _ = pc.Close() })
	processComp.LanetCovDeploy(t, pcf)
	fault = func(name string) { processComp.LanetCovFault(t, pcf, name) }
	return fault, func() error {
		bp, _, err := pcf.NewBlockProcessor(&testscommon.RequestHandlerStub{}, &processMocks.ForkDetectorStub{}, &mock.EpochStartTriggerStub{},
			&mock.BoostrapStorerStub{}, &testscommon.ValidatorStatisticsProcessorStub{}, &mock.HeaderValidatorStub{}, &mock.BlockTrackerStub{},
			&mock.PendingMiniBlocksHandlerStub{}, &sync.RWMutex{}, &testscommon.ScheduledTxsExecutionStub{}, &testscommon.ProcessedMiniBlocksTrackerStub{},
			&testscommon.ReceiptsRepositoryStub{}, &testscommon.BlockProcessingCutoffStub{}, &testscommon.MissingTrieNodesNotifierStub{},
			&testscommon.SentSignatureTrackerStub{}, &processMocks.ExecutionManagerMock{})
		if err != nil {
			require.Nil(t, bp, "no block processor with an error")
		} else {
			require.NotNil(t, bp)
			t.Cleanup(func() { _ = bp.Close() })
		}
		return err
	}
}

func lanetCovFaulted(t *testing.T, meta bool, fault string) error {
	t.Helper()
	apply, build := lanetCovDeployedFactory(t, meta)
	apply(fault)
	return build()
}

func TestQualLanetCovBlockProcessorConstructionFaults(t *testing.T) {
	for _, meta := range []bool{false, true} {
		role := map[bool]string{false: "shard", true: "metachain"}[meta]
		t.Run(role+"/control: a deployment's block processor is constructed", func(t *testing.T) {
			_, build := lanetCovDeployedFactory(t, meta)
			require.NoError(t, build())
		})
		t.Run(role+"/a peer store without rollback status", func(t *testing.T) {
			require.ErrorIs(t, lanetCovFaulted(t, meta, "peer store without rollback status"), process.ErrWrongTypeAssertion)
		})
		t.Run(role+"/an inverted hardfork round exclusion", func(t *testing.T) {
			require.ErrorIs(t, lanetCovFaulted(t, meta, "inverted round exclusion"), common.ErrInvalidHardforkRoundExclusion)
		})
		t.Run(role+"/no rounds handler", func(t *testing.T) {
			require.ErrorIs(t, lanetCovFaulted(t, meta, "no rounds handler"), process.ErrNilEnableRoundsHandler)
		})
	}
	t.Run("shard/a second construction on the same factory", func(t *testing.T) {
		_, build := lanetCovDeployedFactory(t, false)
		require.NoError(t, build())
		require.ErrorIs(t, build(), drwa.ErrInvalidRegistryDelta)
	})
	t.Run("metachain/control: a ready registration ingress, activation and setup are installed", func(t *testing.T) {
		require.NoError(t, lanetCovFaulted(t, true, "ingress and activation ready"))
	})
	t.Run("metachain/activation inputs with a price and no class totals", func(t *testing.T) {
		require.ErrorIs(t, lanetCovFaulted(t, true, "activation inputs without totals"), drwa.ErrActivationIngress)
	})
	t.Run("metachain/a record bound over the maximum leaf size", func(t *testing.T) {
		require.ErrorIs(t, lanetCovFaulted(t, true, "record bound over the maximum leaf size"), drwa.ErrSetupOrigin)
	})
	t.Run("metachain/registration ingress inputs without the startup record's registration bounds", func(t *testing.T) {
		require.ErrorIs(t, lanetCovFaulted(t, true, "registration ingress inputs without the startup record's registration bounds"), drwa.ErrRegistrationIngress)
	})
}

func TestQualR22MetaBlockProcessorRequiresOriginalPlaneStore(t *testing.T) {
	require.ErrorIs(t, lanetCovFaulted(t, true, "classified proposal store lacks native plane-head owner"), state.ErrDRWANetworkPlaneHead)
}
