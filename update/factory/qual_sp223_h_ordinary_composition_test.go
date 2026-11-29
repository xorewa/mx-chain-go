package factory

import (
	"go/ast"
	"go/parser"
	"go/token"
	"reflect"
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

func sp223OrdinarySyncerArgs(shards uint32) ArgsNewAccountsDBSyncersContainerFactory {
	return ArgsNewAccountsDBSyncersContainerFactory{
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
}

// The factory of a node without the protected child mechanism composes what
// upstream composes: one user-accounts syncer per shard and for the metachain,
// one validator-accounts syncer for the metachain, and no child resolver in
// the factory or in any syncer it made.
func TestQualSP223OrdinarySyncerContainerIsUpstreamsComposition(t *testing.T) {
	t.Parallel()

	const shards = uint32(3)
	factory, err := NewAccountsDBSContainerFactory(sp223OrdinarySyncerArgs(shards))
	require.NoError(t, err)
	require.Nil(t, factory.protectedChildren)

	container, err := factory.Create()
	require.NoError(t, err)
	require.Equal(t, int(shards)+2, container.Len())

	users := make([]string, 0, shards+1)
	for shard := uint32(0); shard < shards; shard++ {
		users = append(users, genesis.CreateTrieIdentifier(shard, genesis.UserAccount))
	}
	users = append(users, genesis.CreateTrieIdentifier(core.MetachainShardId, genesis.UserAccount))
	for _, id := range users {
		adapter, errGet := container.Get(id)
		require.NoError(t, errGet, id)
		resolver := reflect.ValueOf(adapter).Elem().FieldByName("protectedChildren")
		require.True(t, resolver.IsValid(), "the user-accounts syncer keeps its resolver in this field")
		require.True(t, resolver.IsNil(), id)
	}
	validators, err := container.Get(genesis.CreateTrieIdentifier(core.MetachainShardId, genesis.ValidatorAccount))
	require.NoError(t, err)
	require.False(t, reflect.ValueOf(validators).Elem().FieldByName("protectedChildren").IsValid(),
		"the validator-accounts syncer has no resolver at all")

	for shard := uint32(0); shard < shards; shard++ {
		_, err = container.Get(genesis.CreateTrieIdentifier(shard, genesis.ValidatorAccount))
		require.Error(t, err, "upstream makes no validator syncer for an execution shard")
	}
}

// The only product composition of this factory, the hard-fork export handler,
// names every upstream argument and not the resolver: on a node built today
// the changed factory therefore always takes the ordinary path. This reads the
// source so that a later switch-on is seen here and decided, not inherited.
func TestQualSP223ExportHandlerComposesTheSyncerFactoryWithoutAResolver(t *testing.T) {
	t.Parallel()

	file, err := parser.ParseFile(token.NewFileSet(), "exportHandlerFactory.go", nil, 0)
	require.NoError(t, err)

	var literals int
	named := make(map[string]bool)
	ast.Inspect(file, func(node ast.Node) bool {
		literal, ok := node.(*ast.CompositeLit)
		if !ok {
			return true
		}
		if ident, isIdent := literal.Type.(*ast.Ident); !isIdent || ident.Name != "ArgsNewAccountsDBSyncersContainerFactory" {
			return true
		}
		literals++
		for _, element := range literal.Elts {
			named[element.(*ast.KeyValueExpr).Key.(*ast.Ident).Name] = true
		}
		return true
	})
	require.Equal(t, 1, literals)

	fields := reflect.TypeOf(ArgsNewAccountsDBSyncersContainerFactory{})
	for i := 0; i < fields.NumField(); i++ {
		name := fields.Field(i).Name
		require.Equal(t, name != "ProtectedChildren", named[name], name)
	}
	require.Len(t, named, fields.NumField()-1)
}
