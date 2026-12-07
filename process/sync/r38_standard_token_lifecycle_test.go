package sync

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/testscommon/hashingMocks"
	"github.com/multiversx/mx-chain-go/testscommon/pool"
	"github.com/multiversx/mx-chain-go/testscommon/processMocks"
	storageMock "github.com/multiversx/mx-chain-go/testscommon/storage"
	"github.com/stretchr/testify/require"
)

func TestR38StandardTokenHeaderCacheReadback(t *testing.T) {
	header := &block.Header{Nonce: 8, Round: 12}
	m := &mock.MarshalizerMock{}
	hasher := &hashingMocks.HasherMock{}
	hash, err := core.CalculateHash(m, hasher, header)
	require.NoError(t, err)
	var removed [][]byte
	boot := &baseBootstrap{marshalizer: m, hasher: hasher, headers: &pool.HeadersPoolStub{
		RemoveHeaderByHashCalled: func(h []byte) { removed = append(removed, h) },
	}}
	m.Fail = true
	require.Nil(t, boot.removeHeaderFromPools(header))
	require.Empty(t, removed)
	m.Fail = false
	require.Equal(t, hash, boot.removeHeaderFromPools(header))
	require.Equal(t, [][]byte{hash}, removed)
}

func TestR38StandardTokenFinalizedRetryBookkeeping(t *testing.T) {
	live := &nonceRecoveryInfo{}
	boot := &baseBootstrap{
		forkDetector:             &processMocks.ForkDetectorStub{GetHighestFinalBlockNonceCalled: func() uint64 { return 15 }},
		mapNonceSyncedWithErrors: map[uint64]uint32{14: 2, 15: 3, 16: 1},
		mapNonceRecoveryAttempts: map[uint64]*nonceRecoveryInfo{14: {}, 15: live},
	}
	boot.cleanNoncesSyncedWithErrorsBehindFinal()
	require.Equal(t, map[uint64]uint32{15: 3, 16: 1}, boot.mapNonceSyncedWithErrors)
	require.Equal(t, map[uint64]*nonceRecoveryInfo{15: live}, boot.mapNonceRecoveryAttempts)
}

func TestR38StandardTokenCheckpointAndHeaderVersionReadback(t *testing.T) {
	bfd := &baseForkDetector{
		headers:             map[uint64][]*headerInfo{4: {{nonce: 4, epoch: 1, round: 7, hash: []byte("committed"), state: process.BHProcessed}}},
		enableEpochsHandler: &enableEpochsHandlerMock.EnableEpochsHandlerStub{},
		enableRoundsHandler: &testscommon.EnableRoundsHandlerStub{},
	}
	bfd.AddCheckpoint(4, 7, []byte("committed"))
	require.Equal(t, &checkpointInfo{nonce: 4, round: 7, hash: []byte("committed")}, bfd.lastCheckpoint())
	async, found := bfd.getHeaderVersion(4, []byte("committed"))
	require.True(t, found)
	require.False(t, async)
	_, found = bfd.getHeaderVersion(5, []byte("not cached"))
	require.False(t, found)
}

func TestR38StandardTokenRecoveryStateReset(t *testing.T) {
	boot := &baseBootstrap{}
	boot.recoveryState.nextGeneration = 12
	boot.recoveryState.candidates[0] = resyncRecoveryCandidate{active: true, generation: 12}
	boot.recoveryActive.Store(true)
	boot.recoveryEvalSet.Store(true)
	boot.mutRecovery.Lock()
	boot.resetRecoveryStateLocked()
	boot.mutRecovery.Unlock()
	require.False(t, boot.recoveryActive.Load())
	require.False(t, boot.recoveryEvalSet.Load())
	require.Empty(t, boot.recoveryState.candidates[0])
	require.EqualValues(t, 12, boot.recoveryState.nextGeneration)
	require.False(t, boot.recoveryState.closed)
	boot.closeRecovery()
	require.True(t, boot.recoveryState.closed)
}

type r38EpochRoundRecorder struct {
	mock.EpochStartTriggerStub
	rounds []uint64
}

func (r *r38EpochRoundRecorder) SetCurrentEpochStartRound(round uint64) {
	r.rounds = append(r.rounds, round)
}

func TestR38StandardTokenMetaEpochStartReadback(t *testing.T) {
	m := &marshal.GogoProtoMarshalizer{}
	raw, err := m.Marshal(&block.MetaBlock{Epoch: 3, Round: 48})
	require.NoError(t, err)
	recorder := &r38EpochRoundRecorder{}
	diskErr := errors.New("disk read unavailable")
	readErr := diskErr
	reads := 0
	boot := &MetaBootstrap{baseBootstrap: &baseBootstrap{
		chainHandler: &testscommon.ChainHandlerStub{GetCurrentBlockHeaderCalled: func() data.HeaderHandler { return &block.MetaBlock{Epoch: 3, Round: 51} }},
		headerStore: &storageMock.StorerStub{GetCalled: func(key []byte) ([]byte, error) {
			reads++
			require.Equal(t, []byte(core.EpochStartIdentifier(3)), key)
			return raw, readErr
		}},
		marshalizer: m,
	}, epochBootstrapper: recorder}
	boot.setLastEpochStartRound()
	require.Empty(t, recorder.rounds)
	readErr = nil
	boot.setLastEpochStartRound()
	require.Equal(t, []uint64{48}, recorder.rounds)
	require.Equal(t, 2, reads)
}

func TestR38StandardTokenRecoveryAccountReadback(t *testing.T) {
	diskErr := errors.New("local disk unavailable")
	for _, want := range []error{nil, diskErr} {
		calls := 0
		syncer := &mock.AccountsDBSyncerStub{SyncAccountsWithDiskCheckCalled: func(root []byte, _ common.StorageMarker, epoch uint32) error {
			calls++
			require.Equal(t, []byte("local root"), root)
			require.EqualValues(t, 3, epoch)
			return want
		}}
		boot := &MetaBootstrap{baseBootstrap: &baseBootstrap{accountsDBSyncer: syncer}, validatorStatisticsDBSyncer: syncer}
		require.ErrorIs(t, boot.syncRecoveryUserAccountsState([]byte("local root"), 3), want)
		require.ErrorIs(t, boot.syncRecoveryValidatorAccountsState([]byte("local root"), 3), want)
		require.Equal(t, 2, calls)
	}
}

func TestR38StandardTokenCompletedRecoveryCandidateLifecycle(t *testing.T) {
	completed := resyncRecoveryCandidate{active: true, generation: 11, parentHash: []byte("completed"), childNonce: 7, childEpoch: 3}
	pending := resyncRecoveryCandidate{active: true, generation: 12, parentHash: []byte("pending"), childNonce: 8, childEpoch: 3}
	boot := &baseBootstrap{}
	boot.recoveryState.candidates[0] = completed
	boot.recoveryState.candidates[1] = pending
	boot.recoveryActive.Store(true)
	action := resyncRecoveryAction{generation: completed.generation, parentHash: completed.parentHash, childNonce: completed.childNonce, childEpoch: completed.childEpoch}
	boot.removeRecoveryCandidate(action)
	require.Empty(t, boot.recoveryState.candidates[0])
	require.Equal(t, pending, boot.recoveryState.candidates[1])
	require.True(t, boot.recoveryActive.Load())
	action = resyncRecoveryAction{generation: pending.generation, parentHash: pending.parentHash, childNonce: pending.childNonce, childEpoch: pending.childEpoch}
	boot.removeRecoveryCandidate(action)
	require.Empty(t, boot.recoveryState.candidates[1])
	require.False(t, boot.recoveryActive.Load())
}
