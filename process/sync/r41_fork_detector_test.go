package sync

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/chainParameters"
	datamock "github.com/multiversx/mx-chain-go/testscommon/dataRetriever"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/stretchr/testify/require"
)

func TestR41ForkDetectorConstructorDependencies(t *testing.T) {
	t.Parallel()
	unavailable := errors.New("genesis storage unavailable")
	for _, meta := range []bool{true, false} {
		name := "shard"
		if meta {
			name = "meta"
		}
		t.Run(name, func(t *testing.T) {
			for _, tc := range []struct {
				name string
				err  error
			}{
				{"round exclusion", common.ErrNilRoundExclusionHandler},
				{"chain parameters", process.ErrNilChainParametersHandler},
				{"process configs", process.ErrNilProcessConfigsHandler},
				{"genesis", unavailable},
			} {
				t.Run(tc.name, func(t *testing.T) {
					round := &mock.RoundHandlerMock{}
					tracker := &mock.BlockTrackerMock{}
					var params common.ChainParametersHandler = &chainParameters.ChainParametersHandlerStub{}
					var configs common.ProcessConfigsHandler = testscommon.GetDefaultProcessConfigsHandler()
					var exclusions []common.RoundExclusionHandler
					switch tc.name {
					case "round exclusion":
						exclusions = []common.RoundExclusionHandler{nil}
					case "chain parameters":
						params = nil
					case "process configs":
						configs = nil
					case "genesis":
						tracker.GetSelfNotarizedHeaderCalled = func(shard uint32, offset uint64) (data.HeaderHandler, []byte, error) {
							require.Equal(t, core.MetachainShardId, shard)
							require.Zero(t, offset)
							return nil, nil, unavailable
						}
					}
					var detector process.ForkDetector
					var err error
					if meta {
						detector, err = NewMetaForkDetector(round, &testscommon.TimeCacheStub{}, tracker, 0, 0,
							&enableEpochsHandlerMock.EnableEpochsHandlerStub{}, &testscommon.EnableRoundsHandlerStub{},
							&datamock.ProofsPoolMock{}, params, configs, exclusions...)
					} else {
						detector, err = NewShardForkDetector(round, &testscommon.TimeCacheStub{}, tracker, 0, 0,
							&enableEpochsHandlerMock.EnableEpochsHandlerStub{}, &testscommon.EnableRoundsHandlerStub{},
							&datamock.ProofsPoolMock{}, params, configs, 0, exclusions...)
					}
					require.ErrorIs(t, err, tc.err)
					require.True(t, check.IfNil(detector))
				})
			}
		})
	}
}

func r41MetaDetectorWithProcessedTip(t *testing.T) *metaForkDetector {
	t.Helper()
	detector, err := NewMetaForkDetector(&mock.RoundHandlerMock{RoundIndex: 10}, &testscommon.TimeCacheStub{},
		&mock.BlockTrackerMock{}, 0, 0, &enableEpochsHandlerMock.EnableEpochsHandlerStub{
			IsFlagEnabledInEpochCalled: func(flag core.EnableEpochFlag, _ uint32) bool {
				return flag == common.AndromedaFlag || flag == common.SupernovaFlag
			},
		}, testscommon.NewEnableRoundsHandlerStub(common.SupernovaRoundFlag),
		&datamock.ProofsPoolMock{HasProofCalled: func(uint32, []byte) bool { return true }},
		&chainParameters.ChainParametersHandlerStub{}, testscommon.GetDefaultProcessConfigsHandler())
	require.NoError(t, err)
	require.NoError(t, detector.AddHeader(&block.MetaBlockV3{Epoch: 1, Nonce: 1, Round: 1}, []byte("parent"), process.BHProcessed, nil, nil))
	require.NoError(t, detector.AddHeader(&block.MetaBlockV3{Epoch: 1, Nonce: 2, Round: 2, PrevHash: []byte("parent")}, []byte("tip"), process.BHProcessed, nil, nil))
	require.Equal(t, uint64(2), detector.finalCheckpoint().nonce)
	require.Equal(t, uint64(1), detector.settledCheckpoint().nonce)
	return detector
}

func TestR41MetaFinalityReconciliation(t *testing.T) {
	t.Parallel()
	t.Run("exact provisional tip", func(t *testing.T) {
		d := r41MetaDetectorWithProcessedTip(t)
		require.False(t, d.ReconcileFinalCheckpoint(1))
		require.True(t, d.ReconcileFinalCheckpoint(2))
		require.Equal(t, uint64(1), d.finalCheckpoint().nonce)
		require.Equal(t, []byte("parent"), d.finalCheckpoint().hash)
		require.Equal(t, uint64(1), d.settledCheckpoint().nonce)
		require.NotEmpty(t, d.headers[2], "exact reconciliation preserves the processed record")
	})
	t.Run("discard provisional suffix", func(t *testing.T) {
		d := r41MetaDetectorWithProcessedTip(t)
		require.False(t, d.ReconcileFinalCheckpointBelow(1))
		require.True(t, d.ReconcileFinalCheckpointBelow(2))
		require.Equal(t, uint64(1), d.finalCheckpoint().nonce)
		require.Equal(t, uint64(1), d.settledCheckpoint().nonce)
		require.Empty(t, d.headers[2])
		require.Equal(t, uint64(1), d.ProbableHighestNonce())
	})
	t.Run("missing independent authority", func(t *testing.T) {
		d := r41MetaDetectorWithProcessedTip(t)
		require.False(t, d.ReconcileFinalCheckpointFromAuthority(2, nil))
		require.False(t, d.ReconcileFinalCheckpointFromAuthority(2, []byte("unavailable")))
		require.Equal(t, uint64(2), d.finalCheckpoint().nonce)
		require.Equal(t, []byte("tip"), d.finalCheckpoint().hash)
		require.Equal(t, uint64(1), d.settledCheckpoint().nonce)
	})
}

func TestR41ShardFinalityIgnoresStaleNotifications(t *testing.T) {
	t.Parallel()
	bfd := newBranchAwareForkDetector(0, 10, []byte("settled"))
	bfd.fork.settledCheckpoint = &checkpointInfo{nonce: 10, round: 10, hash: []byte("settled")}
	d := &shardForkDetector{baseForkDetector: bfd}
	bfd.forkDetector = d
	d.ReceivedSelfNotarizedFromCrossHeaders(1, []data.HeaderHandler{&block.HeaderV3{Nonce: 11, Epoch: 1, Round: 11}}, [][]byte{[]byte("unrelated")})
	require.Empty(t, d.headers[11])
	d.ReceivedSelfNotarizedFromCrossHeaders(core.MetachainShardId, []data.HeaderHandler{&block.HeaderV3{Nonce: 9, Epoch: 1, Round: 9}}, [][]byte{[]byte("old")})
	require.Empty(t, d.headers[9])
	require.False(t, d.ReconcileFinalCheckpointFromAuthority(11, nil))
	require.True(t, d.reconcileAuthorityAlongProcessedAncestryLocked(&checkpointInfo{nonce: 10, hash: []byte("settled")}))
	require.Equal(t, uint64(10), d.finalCheckpoint().nonce)
	require.Equal(t, []byte("settled"), d.settledCheckpoint().hash)
}

func TestR41ShardFinalityAmbiguousNotarization(t *testing.T) {
	t.Parallel()
	bfd := newBranchAwareForkDetector(0, 10, []byte("parent"))
	d := &shardForkDetector{baseForkDetector: bfd}
	first := &headerInfo{nonce: 11, epoch: 1, round: 11, hash: []byte("one"), prevHash: []byte("parent"), state: process.BHNotarized}
	second := &headerInfo{nonce: 11, epoch: 1, round: 12, hash: []byte("two"), prevHash: []byte("parent"), state: process.BHNotarized}
	processed, notarized := d.getProcessedAndNotarizedIndexes([]*headerInfo{first, second})
	require.Equal(t, -1, processed)
	require.Equal(t, -1, notarized)
	one := *first
	two := *second
	one.state, two.state = process.BHProcessed, process.BHProcessed
	d.headers[11] = []*headerInfo{&one, &two}
	require.Nil(t, d.processedChildOnBranchLocked(11, []byte("parent")))
	require.Equal(t, uint64(10), d.finalCheckpoint().nonce)
}

// A newly retained observation may arrive during the proof-pool read. The
// detector must recheck the currently retained descendant before finalizing.
func TestR41ShardFinalityRechecksRetainedDescendant(t *testing.T) {
	t.Parallel()
	parent, child := []byte("parent"), []byte("child")
	bfd := newBranchAwareForkDetector(0, 10, parent)
	bfd.fork.settledCheckpoint = &checkpointInfo{nonce: 10, round: 10, hash: parent}
	d := &shardForkDetector{baseForkDetector: bfd}
	addProvenHeaderInfo(bfd, 11, child, parent, process.BHProcessed)
	reads := 0
	bfd.proofsPool = &datamock.ProofsPoolMock{
		HasProofForDifferentHashCalled: func(shard uint32, nonce uint64, hash []byte) bool {
			require.Zero(t, shard)
			require.Equal(t, uint64(11), nonce)
			require.Equal(t, child, hash)
			reads++
			// The pool query describes its earlier observation. Independently
			// retained notarization has since changed the detector's view.
			require.True(t, bfd.append(&headerInfo{
				epoch: 1, nonce: nonce, round: 12, hash: []byte("new observation"),
				prevHash: parent, state: process.BHNotarized, hasProof: true,
			}))
			return false
		},
	}
	d.finalizeCleanProcessedDescendants()
	require.Equal(t, 1, reads)
	require.Equal(t, uint64(10), d.finalCheckpoint().nonce)
	require.Equal(t, uint64(10), d.settledCheckpoint().nonce)
	require.Len(t, d.headers[11], 2)
	// A proposed state is not a processed or notarized observation.
	processed, notarized := d.getProcessedAndNotarizedIndexes([]*headerInfo{
		{epoch: 1, nonce: 11, round: 11, state: process.BHProposed},
	})
	require.Equal(t, -1, processed)
	require.Equal(t, -1, notarized)
}
