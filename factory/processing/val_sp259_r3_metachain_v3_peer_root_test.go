package processing

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"
)

// Independent validator test (SP2-59 revision 3, D5b), with one producer
// change marked below.
// Synthetic fixtures only. After bootstrap on a V3 (Supernova) metachain
// header, upstream RevertPeerState takes the peer root from the header's last
// execution result (process/peer/process.go:930-939), because
// MetaBlockV3.GetValidatorStatsRootHash returns nil. D5b compares the live
// peer root with the selected header's GetValidatorStatsRootHash
// (drwaGenesisEpochRestartState.go:169-174).
func TestValSP259R3MetachainV3PeerRootAfterBootstrap(t *testing.T) {
	m, h := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	genesis := &block.MetaBlock{Epoch: 0, RootHash: []byte("meta genesis root"), ValidatorStatsRootHash: []byte("captured peer root"), ChainID: []byte("synthetic")}
	raw, err := m.Marshal(genesis)
	require.NoError(t, err)
	plan := &drwaGenesisEpochRestartPlan{headers: map[uint32]data.HeaderHandler{core.MetachainShardId: genesis}, selfHash: h.Compute(string(raw))}

	executedRoot, peerAtBlock := []byte("executed meta root"), []byte("peer root of the last executed result")
	current := &block.MetaBlockV3{Nonce: 2, Round: 2, LastExecutionResult: &block.MetaExecutionResultInfo{
		ExecutionResult: &block.BaseMetaExecutionResult{
			BaseExecutionResult:    &block.BaseExecutionResult{HeaderNonce: 1, RootHash: executedRoot},
			ValidatorStatsRootHash: peerAtBlock,
		},
	}}
	require.True(t, current.IsHeaderV3())
	require.Nil(t, current.GetValidatorStatsRootHash())

	// The root upstream RevertPeerState recreates for this header.
	result, ok := current.GetLastExecutionResultHandler().(data.LastMetaExecutionResultHandler)
	require.True(t, ok)
	upstreamPeerRoot := result.GetExecutionResultHandler().GetValidatorStatsRootHash()
	require.Equal(t, peerAtBlock, upstreamPeerRoot)

	chain := &sp259Chain{genesis: genesis, genesisHash: plan.selfHash, current: current, currentRoot: executedRoot, executed: executedRoot}
	// Producer change (SP2-59 revision 4, R3-1): the validator's version
	// asserted the refusal that shows the defect. This version asserts the
	// required behaviour, so it is red until D5b takes the peer root as
	// upstream RevertPeerState does, and green after.
	err = plan.verifyGenesisEpochBootstrapState(core.MetachainShardId, chain,
		&sp259RootAdapter{root: executedRoot}, &sp259RootAdapter{root: upstreamPeerRoot}, m)
	require.NoError(t, err, "a correctly bootstrapped V3 metachain must pass D5b")
	// The header field, nil on V3, is never the expected peer root.
	err = plan.verifyGenesisEpochBootstrapState(core.MetachainShardId, chain,
		&sp259RootAdapter{root: executedRoot}, &sp259RootAdapter{root: nil}, m)
	require.ErrorIs(t, err, errDRWAGenesisEpochState)
}

// Same class on an execution shard: after bootstrap on a V3 header the user
// root is the last execution result's root (storage bootstrap
// getRootHashForBlock, baseStorageBootstrapper.go:378-388), and V3 bootstrap
// sets no current block root hash (setCurrentBlockInfoV3 uses
// SetCurrentBlockHeaderAndHash, :686).
func TestQualSP259R4ShardV3UserRootAfterBootstrap(t *testing.T) {
	m, h := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	genesis := &block.Header{ShardID: 0, Epoch: 0, RootHash: []byte("shard genesis root"), ChainID: []byte("synthetic")}
	raw, err := m.Marshal(genesis)
	require.NoError(t, err)
	plan := &drwaGenesisEpochRestartPlan{headers: map[uint32]data.HeaderHandler{0: genesis}, selfHash: h.Compute(string(raw))}
	executedRoot := []byte("executed shard root")
	current := &block.HeaderV3{Nonce: 2, Round: 2, ShardID: 0, LastExecutionResult: &block.ExecutionResultInfo{
		ExecutionResult: &block.BaseExecutionResult{HeaderNonce: 1, RootHash: executedRoot},
	}}
	require.True(t, current.IsHeaderV3())
	chain := &sp259Chain{genesis: genesis, genesisHash: plan.selfHash, current: current}
	require.NoError(t, plan.verifyGenesisEpochBootstrapState(0, chain, &sp259RootAdapter{root: executedRoot}, nil, m))
	require.ErrorIs(t, plan.verifyGenesisEpochBootstrapState(0, chain, &sp259RootAdapter{root: []byte("other root")}, nil, m), errDRWAGenesisEpochState)
	malformed := &block.HeaderV3{Nonce: 2, Round: 2, ShardID: 0}
	chain.current = malformed
	require.ErrorIs(t, plan.verifyGenesisEpochBootstrapState(0, chain, &sp259RootAdapter{root: executedRoot}, nil, m), errDRWAGenesisEpochState)
}
