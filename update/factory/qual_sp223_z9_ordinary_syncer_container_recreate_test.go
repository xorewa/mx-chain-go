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
	"github.com/multiversx/mx-chain-go/update/genesis"
	"github.com/multiversx/mx-chain-go/update/mock"
	"github.com/stretchr/testify/require"
)

// The same ordinary fixture compiles on v2.1.9 and DRWA. Two successive
// container constructions from one factory must retain the upstream user
// and validator adapter composition while returning independent containers.
// Neither the syncers nor any network or storage operation is started here.
func TestQualSP223Z9OrdinarySyncerContainerRecreate(t *testing.T) {
	for _, shards := range []uint32{2, 4} {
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
			first, err := factory.Create()
			require.NoError(t, err)
			second, err := factory.Create()
			require.NoError(t, err)
			require.NotSame(t, first, second)
			require.Equal(t, int(shards)+2, first.Len())
			require.Equal(t, first.Len(), second.Len())

			users := make([]uint32, 0, shards+1)
			for shard := uint32(0); shard < shards; shard++ {
				users = append(users, shard)
			}
			users = append(users, core.MetachainShardId)
			check := func(id string, adapterType string) {
				t.Helper()
				a, getErr := first.Get(id)
				require.NoError(t, getErr)
				b, getErr := second.Get(id)
				require.NoError(t, getErr)
				require.Equal(t, adapterType, fmt.Sprintf("%T", a))
				require.Equal(t, adapterType, fmt.Sprintf("%T", b))
				require.NotSame(t, a, b)
				t.Logf("ordinary-adapter %q %s", id, adapterType)
			}
			for _, shard := range users {
				check(genesis.CreateTrieIdentifier(shard, genesis.UserAccount), "*syncer.userAccountsSyncer")
			}
			check(genesis.CreateTrieIdentifier(core.MetachainShardId, genesis.ValidatorAccount), "*syncer.validatorAccountsSyncer")
			t.Logf("ordinary-container-count %d", first.Len())
		})
	}
}
