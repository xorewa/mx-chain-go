package peer_test

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	stateComp "github.com/multiversx/mx-chain-go/factory/state"
	"github.com/multiversx/mx-chain-go/process/peer"
	"github.com/multiversx/mx-chain-go/sharding/nodesCoordinator"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	componentsMock "github.com/multiversx/mx-chain-go/testscommon/components"
	shardingMocks "github.com/multiversx/mx-chain-go/testscommon/shardingMocks"
	"github.com/stretchr/testify/require"
)

// Actual validator-statistics processor and factory-owned native peer trie.
// Consensus inputs are the existing labelled local test fixture, not proof
// of a real elected group or authenticated block history.
func TestQualBaseSP221ValidatorStatisticsReplay(t *testing.T) {
	type observation struct {
		root            []byte
		success, rating uint32
		fees            string
	}
	var plain observation
	for _, enforce := range []bool{false, true} {
		args := componentsMock.GetStateFactoryArgs(componentsMock.GetCoreComponents(), componentsMock.GetStatusCoreComponents())
		storage := dataRetriever.NewChainStorer()
		storage.AddStorer(dataRetriever.UserAccountsUnit, testscommon.CreateMemUnit())
		storage.AddStorer(dataRetriever.PeerAccountsUnit, testscommon.CreateMemUnit())
		args.StorageService = storage
		f, err := stateComp.NewStateComponentsFactory(args)
		require.NoError(t, err)
		managed, err := stateComp.NewManagedStateComponents(f)
		require.NoError(t, err)
		require.NoError(t, managed.Create())
		t.Cleanup(func() { require.NoError(t, managed.Close()) })
		store := managed.PeerAccounts()
		if enforce {
			status, ok := store.(interface{ EnforceRollbackFailure() })
			require.True(t, ok)
			status.EnforceRollbackFailure()
		}
		pk := bytes.Repeat([]byte{0x21}, 32)
		validator := shardingMocks.NewValidatorMock(pk, 1, 1)
		statsArgs := createUpdateTestArgs(make(map[string][]nodesCoordinator.Validator))
		statsArgs.PeerAdapter = store
		statsArgs.Rater = createMockRater()
		statsArgs.NodesCoordinator = &shardingMocks.NodesCoordinatorStub{
			ComputeConsensusGroupCalled: func([]byte, uint64, uint32, uint32) (nodesCoordinator.Validator, []nodesCoordinator.Validator, error) {
				return validator, []nodesCoordinator.Validator{validator}, nil
			},
		}
		stats, err := peer.NewValidatorStatisticsProcessor(statsArgs)
		require.NoError(t, err)
		a, err := store.LoadAccount(pk)
		require.NoError(t, err)
		p := a.(state.PeerAccountHandler)
		p.SetRating(50)
		p.SetTempRating(50)
		require.NoError(t, store.SaveAccount(p))
		before, err := store.Commit()
		require.NoError(t, err)
		before = bytes.Clone(before)
		cache := createMockCache()
		previous, header := generateTestMetaBlockHeaders(cache)
		previous.PubKeysBitmap = []byte{1}
		previous.AccumulatedFees = big.NewInt(100)
		previous.DeveloperFees = big.NewInt(10)
		previous.ValidatorStatsRootHash = before
		read := func() (uint32, uint32, string) {
			a, e := store.GetExistingAccount(pk)
			require.NoError(t, e)
			p := a.(state.PeerAccountHandler)
			return p.GetLeaderSuccessRate().GetNumSuccess(), p.GetTempRating(), p.GetAccumulatedFees().String()
		}
		success, rating, fees := read()
		require.Zero(t, success)
		require.EqualValues(t, 50, rating)
		require.Equal(t, "0", fees)
		run := func() observation {
			t.Helper()
			root, e := stats.UpdatePeerState(header, cache)
			require.NoError(t, e)
			success, rating, fees := read()
			require.EqualValues(t, 1, success)
			require.EqualValues(t, 55, rating)
			require.Equal(t, "9", fees)
			require.Positive(t, store.JournalLen())
			committed, e := store.Commit()
			require.NoError(t, e)
			require.Equal(t, root, committed)
			require.NotEqual(t, before, committed)
			return observation{bytes.Clone(committed), success, rating, fees}
		}
		first := run()
		require.NoError(t, stats.RevertPeerState(&block.MetaBlock{ValidatorStatsRootHash: before}))
		root, err := store.RootHash()
		require.NoError(t, err)
		require.Equal(t, before, root)
		require.Zero(t, store.JournalLen())
		success, rating, fees = read()
		require.Zero(t, success)
		require.EqualValues(t, 50, rating)
		require.Equal(t, "0", fees)
		require.Equal(t, first, run())
		if !enforce {
			plain = first
		} else {
			require.Equal(t, plain, first)
		}
	}
}
