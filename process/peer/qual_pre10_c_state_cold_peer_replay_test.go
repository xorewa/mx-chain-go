package peer_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	stateComp "github.com/multiversx/mx-chain-go/factory/state"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/peer"
	"github.com/multiversx/mx-chain-go/sharding/nodesCoordinator"
	"github.com/multiversx/mx-chain-go/state"
	componentsMock "github.com/multiversx/mx-chain-go/testscommon/components"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	"github.com/multiversx/mx-chain-go/testscommon/shardingMocks"
	"github.com/stretchr/testify/require"
)

// Ordinary local replay through the native V3 statistics writer and fresh
// persistent state factories. The elected group and header/result inputs are
// the labelled test fixture, not a supplied authenticated consensus history.
func TestQualPre10CStateColdPeerReplay(t *testing.T) {
	dir := t.TempDir()
	codec, hasher := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	pk := bytes.Repeat([]byte{0x21}, 32)
	validator := shardingMocks.NewValidatorMock(pk, 1, 1)
	type managedState interface {
		AccountsAdapter() state.AccountsAdapter
		AccountsAdapterProposal() state.AccountsAdapter
		Close() error
	}
	open := func() (managedState, state.AccountsAdapter) {
		t.Helper()
		args := componentsMock.GetStateFactoryArgs(componentsMock.GetCoreComponents(), componentsMock.GetStatusCoreComponents())
		storage := dataRetriever.NewChainStorer()
		users, peers := integrationtests.CreateStorer(filepath.Join(dir, "users")), integrationtests.CreateStorer(filepath.Join(dir, "peers"))
		require.NotNil(t, users)
		require.NotNil(t, peers)
		storage.AddStorer(dataRetriever.UserAccountsUnit, users)
		storage.AddStorer(dataRetriever.PeerAccountsUnit, peers)
		args.StorageService = storage
		args.Config.StateTriesConfig.SnapshotsEnabled = false
		args.Config.StateTriesConfig.AccountsStatePruningEnabled = false
		args.Config.StateTriesConfig.PeerStatePruningEnabled = false
		f, err := stateComp.NewStateComponentsFactory(args)
		require.NoError(t, err)
		managed, err := stateComp.NewManagedStateComponents(f)
		require.NoError(t, err)
		require.NoError(t, managed.Create())
		t.Cleanup(func() { require.NoError(t, managed.Close()) })
		return managed, managed.PeerAccounts()
	}
	// Use a separate capture for each native V3 entry and preserve the
	// ordinary user and proposal state as well as the peer journal.
	type snapshot struct {
		Roots                    [][]byte
		Journals                 []int
		PeerRecord, PeerRootNode []byte
	}
	observe := func(m managedState, store state.AccountsAdapter) snapshot {
		t.Helper()
		var s snapshot
		for _, db := range []state.AccountsAdapter{m.AccountsAdapter(), m.AccountsAdapterProposal(), store} {
			root, err := db.RootHash()
			require.NoError(t, err)
			s.Roots = append(s.Roots, bytes.Clone(root))
			s.Journals = append(s.Journals, db.JournalLen())
		}
		view, err := store.GetTrie(s.Roots[2])
		require.NoError(t, err)
		raw, _, err := view.Get(pk)
		require.NoError(t, err)
		require.NotEmpty(t, raw)
		node, err := view.GetSerializedNode(s.Roots[2])
		require.NoError(t, err)
		require.NotEmpty(t, node)
		s.PeerRecord, s.PeerRootNode = bytes.Clone(raw), bytes.Clone(node)
		return s
	}

	initial, store := open()
	a, err := store.LoadAccount(pk)
	require.NoError(t, err)
	p := a.(state.PeerAccountHandler)
	p.SetRating(50)
	p.SetTempRating(50)
	require.NoError(t, store.SaveAccount(p))
	beforeRoot, err := store.Commit()
	require.NoError(t, err)
	beforeRoot = bytes.Clone(beforeRoot)
	before := observe(initial, store)
	require.Equal(t, []int{0, 0, 0}, before.Journals)
	require.Equal(t, beforeRoot, before.Roots[2])

	previous := &block.MetaBlockV3{Nonce: 1, Round: 1, Epoch: 1, PrevRandSeed: []byte("ordinary-seed"), RandSeed: []byte("ordinary-next"),
		LastExecutionResult: &block.MetaExecutionResultInfo{ExecutionResult: &block.BaseMetaExecutionResult{
			BaseExecutionResult: &block.BaseExecutionResult{}, ValidatorStatsRootHash: beforeRoot,
		}}}
	prevRaw, err := codec.Marshal(previous)
	require.NoError(t, err)
	hash, err := core.CalculateHash(codec, hasher, previous)
	require.NoError(t, err)
	currRaw, err := codec.Marshal(&block.MetaBlockV3{Nonce: 2, Round: 2, Epoch: 1, PrevHash: hash, PrevRandSeed: previous.RandSeed})
	require.NoError(t, err)
	resultRaw, err := codec.Marshal(&block.MetaExecutionResult{AccumulatedFees: big.NewInt(100), DeveloperFees: big.NewInt(10)})
	require.NoError(t, err)
	load := func() (*block.MetaBlockV3, *block.MetaBlockV3, *block.MetaExecutionResult) {
		t.Helper()
		p, h, r := &block.MetaBlockV3{}, &block.MetaBlockV3{}, &block.MetaExecutionResult{}
		require.NoError(t, codec.Unmarshal(p, prevRaw))
		require.NoError(t, codec.Unmarshal(h, currRaw))
		require.NoError(t, codec.Unmarshal(r, resultRaw))
		return p, h, r
	}

	// Each invocation constructs a fresh real statistics owner with the same
	// existing labelled local consensus/rating suppliers.
	replay := func(m managedState, store state.AccountsAdapter) snapshot {
		t.Helper()
		statsArgs := createUpdateTestArgs(make(map[string][]nodesCoordinator.Validator))
		statsArgs.PeerAdapter = store
		flags := enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.SwitchJailWaitingFlag, common.BelowSignedThresholdFlag, common.AndromedaFlag)
		flags.IsFlagEnabledInEpochCalled = func(flag core.EnableEpochFlag, epoch uint32) bool { return flag == common.AndromedaFlag }
		statsArgs.EnableEpochsHandler = flags
		statsArgs.Rater = createMockRater()
		groupCalls := 0
		statsArgs.NodesCoordinator = &shardingMocks.NodesCoordinatorStub{
			ComputeConsensusGroupCalled: func(randomness []byte, round uint64, shard, epoch uint32) (nodesCoordinator.Validator, []nodesCoordinator.Validator, error) {
				require.Equal(t, previous.PrevRandSeed, randomness)
				require.Equal(t, previous.Round, round)
				require.EqualValues(t, core.MetachainShardId, shard)
				require.Equal(t, previous.Epoch, epoch)
				groupCalls++
				return validator, []nodesCoordinator.Validator{validator}, nil
			},
			ConsensusGroupSizeCalled: func(shard, epoch uint32) int {
				require.EqualValues(t, core.MetachainShardId, shard)
				require.Equal(t, previous.Epoch, epoch)
				return 1
			},
		}
		stats, err := peer.NewValidatorStatisticsProcessor(statsArgs)
		require.NoError(t, err)
		p, h, result := load()
		require.NoError(t, stats.RevertPeerState(p))
		require.Equal(t, before, observe(m, store))
		missingRoot, err := stats.UpdatePeerStateV3(h, map[string]data.HeaderHandler{}, result)
		require.ErrorIs(t, err, process.ErrMissingHeader)
		require.EqualError(t, err, fmt.Sprintf("%s - updatePeerState get header from cache - hash: %s, round: %v, nonce: %v",
			process.ErrMissingHeader, hex.EncodeToString(hash), h.Round, h.Nonce))
		require.Nil(t, missingRoot)
		require.Equal(t, before, observe(m, store))
		require.Zero(t, groupCalls)
		p, h, result = load()
		root, err := stats.UpdatePeerStateV3(h, map[string]data.HeaderHandler{string(hash): p}, result)
		require.NoError(t, err)
		require.Equal(t, 1, groupCalls)
		account, err := store.GetExistingAccount(pk)
		require.NoError(t, err)
		v := account.(state.PeerAccountHandler)
		require.EqualValues(t, 1, v.GetLeaderSuccessRate().GetNumSuccess())
		require.EqualValues(t, 55, v.GetTempRating())
		require.Equal(t, "9", v.GetAccumulatedFees().String())
		require.Positive(t, store.JournalLen())
		committed, err := store.Commit()
		require.NoError(t, err)
		require.Equal(t, root, committed)
		require.NotEqual(t, beforeRoot, committed)
		after := observe(m, store)
		require.Equal(t, before.Roots[:2], after.Roots[:2])
		require.Equal(t, []int{0, 0, 0}, after.Journals)
		require.NotEqual(t, before.PeerRecord, after.PeerRecord)
		require.NotEqual(t, before.PeerRootNode, after.PeerRootNode)
		return after
	}

	first := replay(initial, store)
	require.NoError(t, initial.Close())
	cold, coldStore := open()
	require.NotSame(t, store, coldStore)
	// Retained result is readable directly before reexecution, after the
	// original creator and all old storage caches have been closed.
	// Read the actual result checkpoint rather than reconstructing it first.
	resultTrie, err := coldStore.GetTrie(first.Roots[2])
	require.NoError(t, err)
	actual, _, err := resultTrie.Get(pk)
	require.NoError(t, err)
	require.Equal(t, first.PeerRecord, actual)
	node, err := resultTrie.GetSerializedNode(first.Roots[2])
	require.NoError(t, err)
	require.Equal(t, first.PeerRootNode, node)
	require.Equal(t, first, replay(cold, coldStore))
	raw, err := json.Marshal([]snapshot{before, first})
	require.NoError(t, err)
	t.Logf("CSTATE-PEER-ORDINARY %x", sha256.Sum256(raw))
}
