//go:build !race

package process

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/genesis/mock"
	"github.com/multiversx/mx-chain-go/sharding/nodesCoordinator"
	factoryState "github.com/multiversx/mx-chain-go/state/factory"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/testscommon/hashingMocks"
	stateMock "github.com/multiversx/mx-chain-go/testscommon/state"
	"github.com/stretchr/testify/require"
)

// R-8 M1 premise (a) (DESIGN_REVIEW_R3 C-1): real genesis creation on a
// shard node writes the metachain genesis state into that node's own
// user-accounts trie storage (getNewArgForShard builds every other shard's
// genesis accounts over gbc.arg.TrieStorageManagers[UserAccountsUnit]). So a
// shard can open the metachain genesis root from its own storage, and only
// that metachain root.
func TestQualClaudeR8ShardStorageHoldsMetachainGenesisState(t *testing.T) {
	scAddressBytes := bytes.Repeat([]byte{1}, 32)
	initialNodesSetup := &mock.InitialNodesHandlerStub{
		InitialNodesInfoCalled: func() (map[uint32][]nodesCoordinator.GenesisNodeInfoHandler, map[uint32][]nodesCoordinator.GenesisNodeInfoHandler) {
			return map[uint32][]nodesCoordinator.GenesisNodeInfoHandler{
				0: {&mock.GenesisNodeInfoHandlerMock{AddressBytesValue: scAddressBytes, PubKeyBytesValue: bytes.Repeat([]byte{1}, 96)}},
			}, make(map[uint32][]nodesCoordinator.GenesisNodeInfoHandler)
		},
		MinNumberOfNodesCalled: func() uint32 { return 1 },
	}
	arg := createMockArgument(t, "testdata/genesisTest1.json", initialNodesSetup, big.NewInt(22000))
	require.Equal(t, uint32(0), arg.ShardCoordinator.SelfId(), "a shard node")
	gbc, err := NewGenesisBlockCreator(arg)
	require.NoError(t, err)
	blocks, err := gbc.CreateGenesisBlocks()
	require.NoError(t, err)
	meta := blocks[core.MetachainShardId]
	require.NotNil(t, meta)
	metaRoot := meta.GetRootHash()
	require.NotEmpty(t, metaRoot)
	require.NotEqual(t, blocks[0].GetRootHash(), metaRoot)

	accCreator, err := factoryState.NewAccountCreator(factoryState.ArgsAccountCreator{
		Hasher: &hashingMocks.HasherMock{}, Marshaller: &mock.MarshalizerMock{},
		EnableEpochsHandler:    &enableEpochsHandlerMock.EnableEpochsHandlerStub{},
		StateAccessesCollector: &stateMock.StateAccessesCollectorStub{},
	})
	require.NoError(t, err)
	// A fresh reader over the shard node's own storage, as the DRWA shard
	// INITIAL check opens it.
	reader, err := createAccountAdapter(&mock.MarshalizerMock{}, &hashingMocks.HasherMock{}, accCreator,
		arg.TrieStorageManagers[dataRetriever.UserAccountsUnit.String()], &testscommon.PubkeyConverterMock{},
		&enableEpochsHandlerMock.EnableEpochsHandlerStub{})
	require.NoError(t, err)
	tr, err := reader.GetTrie(metaRoot)
	require.NoError(t, err, "the shard storage opens the metachain genesis root")
	opened, err := tr.RootHash()
	require.NoError(t, err)
	require.Equal(t, metaRoot, opened)
	// Negative control: a root that no genesis wrote is absent.
	_, err = reader.GetTrie(bytes.Repeat([]byte{7}, len(metaRoot)))
	require.Error(t, err)
}
