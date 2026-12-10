package peer_test

import (
	"bytes"
	"math/big"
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
	"github.com/multiversx/mx-chain-go/testscommon"
	componentsMock "github.com/multiversx/mx-chain-go/testscommon/components"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/testscommon/shardingMocks"
	"github.com/stretchr/testify/require"
)

// Ordinary V3 peer-state replay uses retained header and result bytes, the
// real peer trie and validator statistics owner. The local elected-group and
// rating fixture is not authenticated consensus or a positive admission.
func TestQualBaseSP221OrdinaryV3PeerContextReplay(t *testing.T) {
	codec, hasher := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	var control []byte
	for _, enforce := range []bool{false, true} {
		args := componentsMock.GetStateFactoryArgs(componentsMock.GetCoreComponents(), componentsMock.GetStatusCoreComponents())
		storage := dataRetriever.NewChainStorer()
		storage.AddStorer(dataRetriever.UserAccountsUnit, testscommon.CreateMemUnit())
		storage.AddStorer(dataRetriever.PeerAccountsUnit, testscommon.CreateMemUnit())
		args.StorageService = storage
		factory, err := stateComp.NewStateComponentsFactory(args)
		require.NoError(t, err)
		managed, err := stateComp.NewManagedStateComponents(factory)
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
		acc, err := store.LoadAccount(pk)
		require.NoError(t, err)
		p := acc.(state.PeerAccountHandler)
		p.SetRating(50)
		p.SetTempRating(50)
		require.NoError(t, store.SaveAccount(p))
		before, err := store.Commit()
		require.NoError(t, err)
		before = bytes.Clone(before)

		prev := &block.MetaBlockV3{Nonce: 1, Round: 1, Epoch: 1, PrevRandSeed: []byte("ordinary-seed"), RandSeed: []byte("ordinary-next"),
			LastExecutionResult: &block.MetaExecutionResultInfo{ExecutionResult: &block.BaseMetaExecutionResult{
				BaseExecutionResult: &block.BaseExecutionResult{}, ValidatorStatsRootHash: before,
			}}}
		prevRaw, err := codec.Marshal(prev)
		require.NoError(t, err)
		hash, err := core.CalculateHash(codec, hasher, prev)
		require.NoError(t, err)
		curr := &block.MetaBlockV3{Nonce: 2, Round: 2, Epoch: 1, PrevHash: hash, PrevRandSeed: prev.RandSeed}
		currRaw, err := codec.Marshal(curr)
		require.NoError(t, err)
		resultRaw, err := codec.Marshal(&block.MetaExecutionResult{AccumulatedFees: big.NewInt(100), DeveloperFees: big.NewInt(10)})
		require.NoError(t, err)

		validator := shardingMocks.NewValidatorMock(pk, 1, 1)
		statsArgs := createUpdateTestArgs(make(map[string][]nodesCoordinator.Validator))
		statsArgs.PeerAdapter = store
		flags := enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.SwitchJailWaitingFlag, common.BelowSignedThresholdFlag, common.AndromedaFlag)
		flags.IsFlagEnabledInEpochCalled = func(flag core.EnableEpochFlag, epoch uint32) bool { return flag == common.AndromedaFlag }
		statsArgs.EnableEpochsHandler = flags
		rater := createMockRater()
		original := rater.ComputeIncreaseProposerCalled
		groupCalls, ratingCalls, sizeCalls := 0, 0, 0
		rater.ComputeIncreaseProposerCalled = func(shard, rating, epoch uint32) uint32 {
			require.EqualValues(t, core.MetachainShardId, shard)
			require.EqualValues(t, 50, rating)
			require.EqualValues(t, 1, epoch)
			ratingCalls++
			return original(shard, rating, epoch)
		}
		statsArgs.Rater = rater
		statsArgs.NodesCoordinator = &shardingMocks.NodesCoordinatorStub{
			ComputeConsensusGroupCalled: func(randomness []byte, round uint64, shard, epoch uint32) (nodesCoordinator.Validator, []nodesCoordinator.Validator, error) {
				require.Equal(t, prev.PrevRandSeed, randomness)
				require.Equal(t, prev.Round, round)
				require.EqualValues(t, core.MetachainShardId, shard)
				require.Equal(t, prev.Epoch, epoch)
				groupCalls++
				return validator, []nodesCoordinator.Validator{validator}, nil
			},
			ConsensusGroupSizeCalled: func(shard, epoch uint32) int {
				require.EqualValues(t, core.MetachainShardId, shard)
				require.Equal(t, prev.Epoch, epoch)
				sizeCalls++
				return 1
			},
		}
		stats, err := peer.NewValidatorStatisticsProcessor(statsArgs)
		require.NoError(t, err)
		load := func() (*block.MetaBlockV3, *block.MetaBlockV3, *block.MetaExecutionResult) {
			p, h, r := &block.MetaBlockV3{}, &block.MetaBlockV3{}, &block.MetaExecutionResult{}
			require.NoError(t, codec.Unmarshal(p, prevRaw))
			require.NoError(t, codec.Unmarshal(h, currRaw))
			require.NoError(t, codec.Unmarshal(r, resultRaw))
			return p, h, r
		}
		_, h, result := load()
		_, err = stats.UpdatePeerStateV3(h, map[string]data.HeaderHandler{}, result)
		require.ErrorIs(t, err, process.ErrMissingHeader)
		root, err := store.RootHash()
		require.NoError(t, err)
		require.Equal(t, before, root)
		require.Zero(t, store.JournalLen())
		require.Zero(t, groupCalls)
		require.Zero(t, ratingCalls)
		run := func() []byte {
			p, h, result := load()
			root, err := stats.UpdatePeerStateV3(h, map[string]data.HeaderHandler{string(hash): p}, result)
			require.NoError(t, err)
			a, err := store.GetExistingAccount(pk)
			require.NoError(t, err)
			validator := a.(state.PeerAccountHandler)
			require.EqualValues(t, 1, validator.GetLeaderSuccessRate().GetNumSuccess())
			require.EqualValues(t, 55, validator.GetTempRating())
			require.Equal(t, "9", validator.GetAccumulatedFees().String())
			require.Positive(t, store.JournalLen())
			committed, err := store.Commit()
			require.NoError(t, err)
			require.Equal(t, root, committed)
			require.NotEqual(t, before, committed)
			return bytes.Clone(committed)
		}
		first := run()
		previous, _, _ := load()
		require.NoError(t, stats.RevertPeerState(previous))
		root, err = store.RootHash()
		require.NoError(t, err)
		require.Equal(t, before, root)
		require.Zero(t, store.JournalLen())
		require.Equal(t, first, run())
		require.Equal(t, 2, groupCalls)
		require.Equal(t, 2, ratingCalls)
		require.Equal(t, 2, sizeCalls)
		if !enforce {
			control = first
		} else {
			require.Equal(t, control, first)
		}
	}
}
