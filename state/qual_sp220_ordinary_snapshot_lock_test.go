package state

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/statistics/disabled"
	"github.com/multiversx/mx-chain-go/state/iteratorChannelsProvider"
	"github.com/multiversx/mx-chain-go/state/lastSnapshotMarker"
	storagemock "github.com/multiversx/mx-chain-go/testscommon/storageManager"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type ordinarySnapshotMetrics struct {
	done chan struct{}
}

func (m *ordinarySnapshotMetrics) UpdateMetricsOnSnapshotStart() {}
func (m *ordinarySnapshotMetrics) UpdateMetricsOnSnapshotCompletion(common.SnapshotStatisticsHandler) {
	close(m.done)
}
func (m *ordinarySnapshotMetrics) GetSnapshotMessage() string { return "ordinary fixture" }
func (m *ordinarySnapshotMetrics) IsInterfaceNil() bool       { return m == nil }

type ordinarySnapshotSyncer struct {
	calls atomic.Int32
}

func (s *ordinarySnapshotSyncer) SyncAccounts([]byte, common.StorageMarker) error {
	s.calls.Add(1)
	return nil
}
func (s *ordinarySnapshotSyncer) IsInterfaceNil() bool { return s == nil }

func TestQualSP220OrdinarySnapshotCompletesWithoutProtectedResolverLock(t *testing.T) {
	root := []byte("ordinary snapshot root")
	const epoch = uint32(0)
	metrics := &ordinarySnapshotMetrics{done: make(chan struct{})}
	syncer := &ordinarySnapshotSyncer{}
	manager := &snapshotsManager{
		processingMode:     common.Normal,
		stateMetrics:       metrics,
		channelsProvider:   iteratorChannelsProvider.NewPeerStateIteratorChannelsProvider(),
		stateStatsHandler:  disabled.NewStateStatistics(),
		lastSnapshotMarker: lastSnapshotMarker.NewLastSnapshotMarker(),
		trieSyncer:         syncer,
	}
	// This is the normal worker's first and only storage snapshot. Pause it
	// until snapshotState has finished its upstream getTrieSyncer lock.
	release := make(chan struct{})
	var snapshots, activeWrites atomic.Int32
	storage := &storagemock.StorageManagerStub{
		TakeSnapshotCalled: func(address string, child, parent []byte, _ *common.TrieIteratorChannels, _ chan []byte, stats common.SnapshotStatisticsHandler, gotEpoch uint32) {
			<-release
			snapshots.Add(1)
			assert.Empty(t, address)
			assert.Equal(t, root, child)
			assert.Equal(t, root, parent)
			assert.Equal(t, epoch, gotEpoch)
			stats.SnapshotFinished()
		},
		PutInEpochWithoutCacheCalled: func(key, value []byte, gotEpoch uint32) error {
			activeWrites.Add(1)
			assert.Equal(t, []byte(common.ActiveDBKey), key)
			assert.Equal(t, []byte(common.ActiveDBVal), value)
			assert.Equal(t, epoch, gotEpoch)
			return nil
		},
	}
	require.Nil(t, manager.protectedChildren.Load())
	manager.snapshotState(root, epoch, storage, newSnapshotStatistics(1, 1))
	manager.mutex.Lock()
	close(release)
	completed := false
	select {
	case <-metrics.done:
		completed = true
	case <-time.After(5 * time.Second):
	}
	manager.mutex.Unlock()
	// Drain the worker after releasing the lock even if a regression blocked it.
	if !completed {
		select {
		case <-metrics.done:
		case <-time.After(5 * time.Second):
			t.Fatal("snapshot worker did not complete after releasing the manager mutex")
		}
	}
	require.True(t, completed, "ordinary worker must finish while the manager mutex is held")
	require.EqualValues(t, 1, snapshots.Load(), "only the upstream main trie snapshot is taken")
	require.EqualValues(t, 1, activeWrites.Load())
	require.Zero(t, syncer.calls.Load())
	require.Nil(t, manager.protectedChildren.Load())
}

func TestQualSP220SnapshotResolverPublishedOnce(t *testing.T) {
	manager := &snapshotsManager{}
	require.ErrorIs(t, manager.installProtectedChildResolver(nil), errProtectedChild)
	require.Nil(t, manager.protectedChildren.Load())

	// Concurrent setup specimens demonstrate publication of exactly one complete
	// resolver, never replacement by a later installation.
	const installers = 8
	type result struct {
		want error
		err  error
	}
	results := make(chan result, installers)
	start := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(installers)
	for i := 0; i < installers; i++ {
		go func() {
			defer wg.Done()
			want := errors.New("fixture resolver result")
			<-start
			err := manager.installProtectedChildResolver(func(common.RootHashHolder) ([]ProtectedChildReference, error) {
				return nil, want
			})
			results <- result{want: want, err: err}
		}()
	}
	close(start)
	wg.Wait()
	close(results)
	var winner error
	for r := range results {
		if r.err == nil {
			require.Nil(t, winner)
			winner = r.want
		} else {
			require.ErrorIs(t, r.err, errProtectedChild)
		}
	}
	require.NotNil(t, winner)
	resolve := manager.protectedChildren.Load()
	require.NotNil(t, resolve)
	_, err := (*resolve)(nil)
	require.ErrorIs(t, err, winner)
}
