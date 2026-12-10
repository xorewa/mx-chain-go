package factory

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/big"
	"sync/atomic"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/statistics/disabled"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/state/accounts"
	"github.com/multiversx/mx-chain-go/state/syncer"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/cache"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/trie"
	"github.com/multiversx/mx-chain-go/trie/storageMarker"
	"github.com/multiversx/mx-chain-go/update/genesis"
	"github.com/multiversx/mx-chain-go/update/mock"
	"github.com/stretchr/testify/require"
)

// This fixture is executed unchanged against the pinned upstream v2.1.9
// factory and the candidate. Only ordinary, populated local tries are used.
func TestQualR38SP223OrdinaryFactorySyncReadback(t *testing.T) {
	for _, kind := range []string{"shard-user", "meta-user", "meta-peer"} {
		t.Run(kind, func(t *testing.T) {
			mar := &marshal.GogoProtoMarshalizer{}
			hash := blake2b.NewBlake2b()
			epoch := &enableEpochsHandlerMock.EnableEpochsHandlerStub{}
			storer := testscommon.NewSnapshotPruningStorerMock()
			manager, err := trie.NewTrieStorageManager(trie.NewTrieStorageManagerArgs{
				MainStorer: storer, Marshalizer: mar, Hasher: hash,
				GeneralConfig: config.TrieStorageManagerConfig{
					PruningBufferLen: 1000, SnapshotsBufferLen: 10, SnapshotsGoroutinesPerCore: 1,
				},
				IdleProvider: &testscommon.ProcessStatusHandlerStub{},
				Identifier:   "ordinary-factory-sync", StatsCollector: disabled.NewStateStatistics(),
			})
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, manager.Close()) })

			makeTrie := func(key, value []byte) []byte {
				t.Helper()
				tr, createErr := trie.NewTrie(manager, mar, hash, epoch, 2)
				require.NoError(t, createErr)
				require.NoError(t, tr.Update(key, value))
				require.NoError(t, tr.Commit())
				root, rootErr := tr.RootHash()
				require.NoError(t, rootErr)
				require.NotEmpty(t, root)
				return root
			}
			childKey, childValue := []byte("ordinary/value"), []byte("ordinary-data")
			var childRoot []byte
			accountKey := bytes.Repeat([]byte{0x31}, 32)
			var accountBytes []byte
			id := genesis.CreateTrieIdentifier(0, genesis.UserAccount)
			switch kind {
			case "shard-user", "meta-user":
				childRoot = makeTrie(childKey, childValue)
				accountBytes, err = mar.Marshal(&accounts.UserAccountData{
					Address: accountKey, Nonce: 7, Balance: big.NewInt(42),
					RootHash: childRoot, DeveloperReward: big.NewInt(0),
				})
				if kind == "meta-user" {
					id = genesis.CreateTrieIdentifier(core.MetachainShardId, genesis.UserAccount)
				}
			case "meta-peer":
				accountKey = bytes.Repeat([]byte{0x45}, 96)
				accountBytes, err = mar.Marshal(&accounts.PeerAccountData{
					BLSPublicKey: accountKey, RewardAddress: bytes.Repeat([]byte{0x31}, 32),
					AccumulatedFees: big.NewInt(8), Nonce: 3, Rating: 11,
				})
				id = genesis.CreateTrieIdentifier(core.MetachainShardId, genesis.ValidatorAccount)
			}
			require.NoError(t, err)
			mainRoot := makeTrie(accountKey, accountBytes)

			var requests atomic.Int64
			factory, err := NewAccountsDBSContainerFactory(ArgsNewAccountsDBSyncersContainerFactory{
				TrieCacher: cache.NewCacherMock(),
				RequestHandler: &testscommon.RequestHandlerStub{
					RequestTrieNodesCalled: func(uint32, [][]byte, string) { requests.Add(1) },
				},
				ShardCoordinator: &mock.CoordinatorStub{NumberOfShardsCalled: func() uint32 { return 2 }},
				Hasher:           hash, Marshalizer: mar, TrieStorageManager: manager,
				TimoutGettingTrieNode: 3 * time.Second, MaxTrieLevelInMemory: 2,
				NumConcurrentTrieSyncers: 1, MaxHardCapForMissingNodes: 100,
				TrieSyncerVersion: 2, CheckNodesOnDisk: true,
				AddressPubKeyConverter: &testscommon.PubkeyConverterStub{},
				EnableEpochsHandler:    epoch,
			})
			require.NoError(t, err)
			container, err := factory.Create()
			require.NoError(t, err)
			adapter, err := container.Get(id)
			require.NoError(t, err)

			snapshot := func() map[string][]byte {
				state := make(map[string][]byte)
				storer.RangeKeys(func(key, value []byte) bool {
					state[fmt.Sprintf("%x", key)] = bytes.Clone(value)
					return true
				})
				return state
			}
			before := snapshot()
			require.NotEmpty(t, before)
			require.ErrorIs(t, adapter.SyncAccounts(mainRoot, nil), syncer.ErrNilStorageMarker)
			require.Equal(t, before, snapshot())
			require.Empty(t, adapter.GetSyncedTries())

			require.NoError(t, adapter.SyncAccounts(mainRoot, storageMarker.NewTrieStorageMarker()))
			synced := adapter.GetSyncedTries()
			expectedCount := 1
			if childRoot != nil {
				expectedCount++
			}
			require.Len(t, synced, expectedCount)
			read := func(root, key, expected []byte) []byte {
				t.Helper()
				tr := synced[string(root)]
				require.NotNil(t, tr)
				gotRoot, rootErr := tr.RootHash()
				require.NoError(t, rootErr)
				require.Equal(t, root, gotRoot)
				got, _, getErr := tr.Get(key)
				require.NoError(t, getErr)
				require.Equal(t, expected, got)
				return got
			}
			main := read(mainRoot, accountKey, accountBytes)
			var child []byte
			if childRoot != nil {
				child = read(childRoot, childKey, childValue)
			}
			syncedMarker, err := storer.Get([]byte(common.TrieSyncedKey))
			require.NoError(t, err)
			require.Equal(t, []byte(common.TrieSyncedVal), syncedMarker)
			activeMarker, err := storer.Get([]byte(common.ActiveDBKey))
			require.NoError(t, err)
			require.Equal(t, []byte(common.ActiveDBVal), activeMarker)
			require.Zero(t, requests.Load())
			receipt, err := json.Marshal(map[string]interface{}{
				"class": kind, "mainRoot": mainRoot, "account": main,
				"dataRoot": childRoot, "data": child, "synced": syncedMarker, "active": activeMarker,
				"store": snapshot(),
			})
			require.NoError(t, err)
			t.Logf("SP223_ORDINARY_SYNC %s", receipt)
		})
	}
}
