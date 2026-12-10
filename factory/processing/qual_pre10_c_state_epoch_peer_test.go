package processing_test

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"reflect"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/factory/mock"
	processComp "github.com/multiversx/mx-chain-go/factory/processing"
	"github.com/multiversx/mx-chain-go/sharding/nodesCoordinator"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon/components"
	"github.com/multiversx/mx-chain-go/trie"
	"github.com/stretchr/testify/require"
)

func TestQualPre10CStateInstalledEpochPeerReadback(t *testing.T) {
	coord := mock.NewMultiShardsCoordinatorMock(2)
	coord.CurrentShard = common.MetachainShardId
	args := components.GetProcessComponentsFactoryArgs(coord)
	t.Cleanup(func() {
		for _, v := range []interface{}{args.BootstrapComponents, args.StatusComponents, args.StatusCoreComponents, args.State, args.Data, args.Network, args.Crypto, args.CoreData} {
			if closer, ok := v.(interface{ Close() error }); ok {
				require.NoError(t, closer.Close())
			}
		}
	})
	coord.ComputeIdCalled = func(address []byte) uint32 {
		protocol, err := args.CoreData.AddressPubKeyConverter().Decode(testingProtocolSustainabilityAddress)
		require.NoError(t, err)
		if bytes.Equal(protocol, address) {
			return 0
		}
		return coord.CurrentShard
	}
	fundGenesisWallets(t, args)
	factory, err := processComp.NewProcessComponentsFactory(args)
	require.NoError(t, err)
	managed, err := processComp.NewManagedProcessComponents(factory)
	require.NoError(t, err)
	require.NoError(t, managed.Create())
	t.Cleanup(func() { require.NoError(t, managed.Close()) })
	stats, trigger := managed.ValidatorsStatistics(), managed.EpochStartTrigger()
	user, peer := args.State.AccountsAdapter(), args.State.PeerAccounts()
	cStateOwnerSame(t, cStateOwnerField(t, reflect.ValueOf(stats), "peerAdapter"), reflect.ValueOf(peer), "statistics native peer creator")
	genesis := args.Data.Blockchain().GetGenesisHeader()
	require.NotNil(t, genesis)
	genesisBytes, err := args.CoreData.InternalMarshalizer().Marshal(genesis)
	require.NoError(t, err)
	require.Equal(t, genesis.GetEpoch(), trigger.Epoch())
	ur, err := user.RootHash()
	require.NoError(t, err)
	ur = bytes.Clone(ur)
	pr, err := peer.RootHash()
	require.NoError(t, err)
	pr = bytes.Clone(pr)
	require.NotEqual(t, ur, pr)
	require.NotEmpty(t, pr)
	uj, pj := user.JournalLen(), peer.JournalLen()
	require.Zero(t, uj)
	require.Zero(t, pj)
	unchanged := func() {
		t.Helper()
		after, err := user.RootHash()
		require.NoError(t, err)
		require.Equal(t, ur, after)
		require.Equal(t, uj, user.JournalLen())
		after, err = peer.RootHash()
		require.NoError(t, err)
		require.Equal(t, pr, after)
		require.Equal(t, pj, peer.JournalLen())
		require.Equal(t, genesis.GetEpoch(), trigger.Epoch())
		gotGenesis, err := args.CoreData.InternalMarshalizer().Marshal(args.Data.Blockchain().GetGenesisHeader())
		require.NoError(t, err)
		require.Equal(t, genesisBytes, gotGenesis)
	}
	root, err := stats.RootHash()
	require.NoError(t, err)
	require.Equal(t, pr, root)
	unchanged()
	eligible, waiting := args.CoreData.GenesisNodesSetup().InitialNodesInfo()
	type record struct {
		Key, Reward          []byte
		Shard, Index, Rating uint32
		List                 string
	}
	expected := map[string]record{}
	for _, group := range []struct {
		list  string
		nodes map[uint32][]nodesCoordinator.GenesisNodeInfoHandler
	}{{string(common.EligibleList), eligible}, {string(common.WaitingList), waiting}} {
		for shard, nodes := range group.nodes {
			require.True(t, shard < coord.NumberOfShards() || shard == common.MetachainShardId)
			for i, node := range nodes {
				key := node.PubKeyBytes()
				require.NotContains(t, expected, string(key))
				expected[string(key)] = record{bytes.Clone(key), bytes.Clone(node.AddressBytes()), shard, uint32(i), node.GetInitialRating(), group.list}
			}
		}
	}
	require.NotEmpty(t, expected)
	observe := func() []byte {
		t.Helper()
		roster, err := stats.GetValidatorInfoForRootHash(pr)
		require.NoError(t, err)
		require.NotNil(t, roster)
		all := roster.GetAllValidatorsInfo()
		require.Len(t, all, len(expected))
		got := map[string]record{}
		for _, v := range all {
			key := v.GetPublicKey()
			require.NotContains(t, got, string(key))
			require.Equal(t, v.GetRating(), v.GetTempRating())
			require.Zero(t, v.GetLeaderSuccess())
			require.Zero(t, v.GetLeaderFailure())
			got[string(key)] = record{bytes.Clone(key), bytes.Clone(v.GetRewardAddress()), v.GetShardId(), v.GetIndex(), v.GetRating(), v.GetList()}
			account, err := peer.GetExistingAccount(key)
			require.NoError(t, err)
			p, ok := account.(state.PeerAccountHandler)
			require.True(t, ok)
			require.Equal(t, p.GetRating(), v.GetRating())
			require.Equal(t, p.GetTempRating(), v.GetTempRating())
			require.Equal(t, p.GetShardId(), v.GetShardId())
			require.Equal(t, p.GetIndexInList(), v.GetIndex())
			require.Equal(t, p.GetRewardAddress(), v.GetRewardAddress())
		}
		require.Equal(t, expected, got)
		unchanged()
		// Encode by hex keys rather than strings containing arbitrary BLS bytes.
		keyed := map[string]record{}
		for _, rec := range got {
			keyed[hex.EncodeToString(rec.Key)] = rec
		}
		raw, err := json.Marshal(keyed)
		require.NoError(t, err)
		return raw
	}
	first := observe()
	stored, err := peer.GetTrie(pr)
	require.NoError(t, err)
	missing := args.CoreData.Hasher().Compute("ordinary absent installed validator root")
	require.NotEqual(t, pr, missing)
	bad, err := stats.GetValidatorInfoForRootHash(missing)
	want := core.NewGetNodeFromDBErrWithKey(missing, trie.ErrKeyNotFound, stored.GetStorageManager().GetIdentifier())
	require.EqualError(t, err, want.Error())
	require.Equal(t, want, err)
	require.Nil(t, bad)
	unchanged()
	require.Equal(t, first, observe())
	t.Logf("CSTATE-EPOCH-PEER epoch=%d user=%x peer=%x roster=%x", trigger.Epoch(), ur, pr, args.CoreData.Hasher().Compute(string(first)))
}
