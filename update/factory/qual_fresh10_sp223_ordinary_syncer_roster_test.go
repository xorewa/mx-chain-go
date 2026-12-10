package factory

import (
	"fmt"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/cache"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/testscommon/hashingMocks"
	"github.com/multiversx/mx-chain-go/testscommon/marshallerMock"
	"github.com/multiversx/mx-chain-go/testscommon/storageManager"
	"github.com/multiversx/mx-chain-go/update"
	"github.com/multiversx/mx-chain-go/update/genesis"
	"github.com/multiversx/mx-chain-go/update/mock"
	"github.com/stretchr/testify/require"
)

// Restore the constructor roster and exact absent-key observations not covered
// by the separate populated ordinary trie readback. No synchronization runs.
func TestQualFresh10SP223OrdinarySyncerRoster(t *testing.T) {
	for _, shards := range []uint32{1, 3} {
		t.Run(fmt.Sprintf("shards_%d", shards), func(t *testing.T) {
			args := ArgsNewAccountsDBSyncersContainerFactory{
				TrieCacher:                cache.NewCacherMock(),
				RequestHandler:            &testscommon.RequestHandlerStub{},
				ShardCoordinator:          &mock.CoordinatorStub{NumberOfShardsCalled: func() uint32 { return shards }},
				Hasher:                    &hashingMocks.HasherMock{},
				Marshalizer:               marshallerMock.MarshalizerMock{},
				TrieStorageManager:        &storageManager.StorageManagerStub{},
				TimoutGettingTrieNode:     time.Second,
				MaxTrieLevelInMemory:      2,
				NumConcurrentTrieSyncers:  1,
				MaxHardCapForMissingNodes: 100,
				TrieSyncerVersion:         2,
				AddressPubKeyConverter:    &testscommon.PubkeyConverterStub{},
				EnableEpochsHandler:       &enableEpochsHandlerMock.EnableEpochsHandlerStub{},
			}
			factory, err := NewAccountsDBSContainerFactory(args)
			require.NoError(t, err)
			container, err := factory.Create()
			require.NoError(t, err)
			before := container.Len()
			require.Equal(t, int(shards)+2, before)

			// Check the full one-shard roster. The existing three-shard
			// composition test already exercises that positive roster.
			checkPresent := func(id string) {
				t.Helper()
				adapter, getErr := container.Get(id)
				require.NoError(t, getErr, id)
				require.NotNil(t, adapter, id)
				isNil := adapter.IsInterfaceNil()
				require.False(t, isNil, id)
			}
			if shards == 1 {
				checkPresent(genesis.CreateTrieIdentifier(0, genesis.UserAccount))
				checkPresent(genesis.CreateTrieIdentifier(core.MetachainShardId, genesis.UserAccount))
			}
			// A valid validator adapter is the intact control for the
			// absent execution-shard validator keys.
			metaValidator := genesis.CreateTrieIdentifier(core.MetachainShardId, genesis.ValidatorAccount)
			checkPresent(metaValidator)
			for shard := uint32(0); shard < shards; shard++ {
				id := genesis.CreateTrieIdentifier(shard, genesis.ValidatorAccount)
				absent, getErr := container.Get(id)
				require.ErrorIs(t, getErr, update.ErrInvalidContainerKey, id)
				require.Nil(t, absent, id)
				after := container.Len()
				require.Equal(t, before, after, id)
				checkPresent(metaValidator)
			}
			t.Logf("ordinary roster: shards=%d count=%d missingValidators=%d", shards, before, shards)
		})
	}
}
