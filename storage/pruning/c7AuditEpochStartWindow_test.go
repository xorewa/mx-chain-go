package pruning_test

import (
	"fmt"
	"sort"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/statistics/disabled"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/storage/database"
	"github.com/multiversx/mx-chain-go/storage/mock"
	"github.com/multiversx/mx-chain-go/storage/pruning"
	"github.com/multiversx/mx-chain-go/testscommon"
)

// C7 audit tests for the closeAndDestroyPersisters keep-window guard.

type c7Persister struct {
	storage.Persister
	epoch uint32
	log   *c7DestroyLog
}

type c7DestroyLog struct {
	mut       sync.Mutex
	destroyed map[uint32]int
}

func (p *c7Persister) DestroyClosed() error {
	p.log.mut.Lock()
	p.log.destroyed[p.epoch]++
	p.log.mut.Unlock()
	return p.Persister.DestroyClosed()
}

func (l *c7DestroyLog) epochs() []uint32 {
	l.mut.Lock()
	defer l.mut.Unlock()
	res := make([]uint32, 0, len(l.destroyed))
	for e := range l.destroyed {
		res = append(res, e)
	}
	sort.Slice(res, func(i, j int) bool { return res[i] < res[j] })
	return res
}

type c7Case struct {
	keep, active, start uint32
	clean, remove       bool
	trie                bool
}

func (c c7Case) String() string {
	return fmt.Sprintf("trie=%v keep=%d active=%d start=%d clean=%v remove=%v", c.trie, c.keep, c.active, c.start, c.clean, c.remove)
}

type c7Storer interface {
	ChangeEpochSimple(epoch uint32) error
	CreateNextEpochPersisterIfNeeded(epoch uint32)
	GetPersistersEpochs() []uint32
	GetActivePersistersEpochs() []uint32
	PutInEpoch(key, data []byte, epoch uint32) error
	Close() error
}

func c7NewStorer(t *testing.T, c c7Case) (c7Storer, *c7DestroyLog) {
	destroyLog := &c7DestroyLog{destroyed: make(map[uint32]int)}
	var mut sync.Mutex
	dbs := make(map[string]storage.Persister)
	factory := &mock.PersisterFactoryStub{
		CreateCalled: func(path string) (storage.Persister, error) {
			mut.Lock()
			defer mut.Unlock()
			var epoch uint32
			_, err := fmt.Sscanf(path, "c7/Epoch_%d/", &epoch)
			if err != nil {
				return nil, err
			}
			db, ok := dbs[path]
			if !ok {
				mem := database.NewMemDB()
				if c.trie {
					// every epoch DB holds a complete state, so the trie keeps only the minimum needed
					_ = mem.Put([]byte(common.ActiveDBKey), []byte(common.ActiveDBVal))
				}
				db = &c7Persister{Persister: mem, epoch: epoch, log: destroyLog}
				dbs[path] = db
			}
			return db, nil
		},
	}
	cacheConf, dbConf := getDummyConfig()
	epochsData := pruning.EpochArgs{StartingEpoch: c.start, NumOfEpochsToKeep: c.keep, NumOfActivePersisters: c.active}
	args := pruning.StorerArgs{
		PruningEnabled:   true,
		Identifier:       "id",
		ShardCoordinator: mock.NewShardCoordinatorMock(0, 2),
		PathManager: &testscommon.PathManagerStub{PathForEpochCalled: func(shardId string, epoch uint32, identifier string) string {
			return fmt.Sprintf("c7/Epoch_%d/Shard_%s/%s", epoch, shardId, identifier)
		}},
		CacheConf:              cacheConf,
		DbPath:                 dbConf.FilePath,
		PersisterFactory:       factory,
		EpochsData:             epochsData,
		Notifier:               &mock.EpochStartNotifierStub{},
		OldDataCleanerProvider: &testscommon.OldDataCleanerProviderStub{ShouldCleanCalled: func() bool { return c.clean }},
		CustomDatabaseRemover:  &testscommon.CustomDatabaseRemoverStub{ShouldRemoveCalled: func(string, uint32) bool { return c.remove }},
		MaxBatchSize:           10,
		StateStatsHandler:      disabled.NewStateStatistics(),
	}
	if c.trie {
		args.PersistersTracker = pruning.NewTriePersisterTracker(epochsData)
		tps, err := pruning.NewTriePruningStorer(args)
		require.NoError(t, err)
		return tps, destroyLog
	}
	args.PersistersTracker = pruning.NewPersistersTracker(epochsData)
	ps, err := pruning.NewPruningStorer(args)
	require.NoError(t, err)
	return ps, destroyLog
}

// notify replays the storer's epoch-start handler synchronously: changeEpoch, then the next-epoch persister.
func c7Notify(t *testing.T, s c7Storer, epoch uint32) {
	require.NoError(t, s.ChangeEpochSimple(epoch))
	s.CreateNextEpochPersisterIfNeeded(epoch)
}

func c7Contains(list []uint32, v uint32) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func c7OldestInWindow(epoch uint32, keep uint32) uint32 {
	if epoch+1 < keep {
		return 0
	}
	return epoch + 1 - keep
}

// After a restart in any bootstrap epoch, for every combination of keep / active / cleaner / remover and both the
// plain and the trie storer, at each later epoch start:
//   - every epoch inside the keep window stays in the map and accepts PutInEpoch;
//   - every active persister is in the map (no activePersisters/map divergence);
//   - no DB inside the keep window, and no active DB, is ever destroyed;
//   - for the plain storer with the cleaner on, nothing outside [oldest kept, epoch+1] remains (bounded disk).
func TestC7Audit_EpochStartAfterRestartKeepWindowInvariants(t *testing.T) {
	t.Parallel()

	cases := make([]c7Case, 0)
	for _, trie := range []bool{false, true} {
		for keep := uint32(1); keep <= 6; keep++ {
			for active := uint32(1); active <= keep; active++ {
				if trie && active < 2 {
					continue
				}
				for start := uint32(0); start <= keep+2; start++ {
					for _, clean := range []bool{false, true} {
						for _, remove := range []bool{false, true} {
							cases = append(cases, c7Case{keep: keep, active: active, start: start, clean: clean, remove: remove, trie: trie})
						}
					}
				}
			}
		}
	}

	for _, c := range cases {
		c := c
		t.Run(c.String(), func(t *testing.T) {
			t.Parallel()
			s, destroyLog := c7NewStorer(t, c)
			defer func() { _ = s.Close() }()

			for epoch := c.start; epoch <= c.start+c.keep+3; epoch++ {
				c7Notify(t, s, epoch)

				mapEpochs := s.GetPersistersEpochs()
				activeEpochs := s.GetActivePersistersEpochs()
				oldestInWindow := c7OldestInWindow(epoch, c.keep)

				for _, a := range activeEpochs {
					require.True(t, c7Contains(mapEpochs, a), "%s epoch %d: active epoch %d missing from map %v", c, epoch, a, mapEpochs)
				}
				for e := oldestInWindow; e <= epoch; e++ {
					require.True(t, c7Contains(mapEpochs, e), "%s epoch %d: epoch %d inside keep window missing from map %v", c, epoch, e, mapEpochs)
					require.NoError(t, s.PutInEpoch([]byte(fmt.Sprintf("k%d", e)), []byte("v"), e), "%s epoch %d", c, epoch)
				}
				for _, d := range destroyLog.epochs() {
					require.Less(t, d, oldestInWindow, "%s epoch %d: destroyed epoch %d inside keep window", c, epoch, d)
					require.False(t, c7Contains(activeEpochs, d), "%s epoch %d: destroyed epoch %d is active", c, epoch, d)
				}
				if !c.trie && c.clean {
					for _, m := range mapEpochs {
						require.True(t, m >= oldestInWindow && m <= epoch+1, "%s epoch %d: map %v holds epoch %d outside [%d,%d]", c, epoch, mapEpochs, m, oldestInWindow, epoch+1)
					}
				}
				if !c.clean && !c.remove {
					// nothing is ever dropped: every epoch loaded or created stays
					require.Empty(t, destroyLog.epochs())
				}
			}
		})
	}
}

// Same defect without a restart: a node running from genesis that receives the epoch-start notification of
// epoch keep-1 a second time, after the next-epoch persister has been created, must not drop the keep window.
func TestC7Audit_RepeatedEpochStartNotificationBeforeKeepWindowIsFull(t *testing.T) {
	t.Parallel()

	c := c7Case{keep: 4, active: 3, start: 0, clean: true}
	s, _ := c7NewStorer(t, c)
	defer func() { _ = s.Close() }()
	for epoch := uint32(1); epoch <= c.keep-1; epoch++ {
		c7Notify(t, s, epoch)
	}
	c7Notify(t, s, c.keep-1)

	for e := uint32(0); e <= c.keep-1; e++ {
		require.NoError(t, s.PutInEpoch([]byte("k"), []byte("v"), e), "epoch %d", e)
	}
}
