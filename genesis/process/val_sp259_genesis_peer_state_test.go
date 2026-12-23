package process

import (
	"bytes"
	"encoding/hex"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/genesis/mock"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/sharding/nodesCoordinator"
	"github.com/multiversx/mx-chain-go/state/accounts"
	stateMock "github.com/multiversx/mx-chain-go/testscommon/state"
)

// Independent validator test (SP2-59 V-1, not producer work). The design
// skips the genesis rerun for a persisted genesis-epoch restart. The
// validator-statistics root that finalizeGenesisHeaders computes afterwards
// (processComponents.go:1188) is the peer adapter root after the statistics
// processor's saveInitialState. It equals the rerun's value only if the
// genesis process itself writes nothing to the peer (validator) adapter.
// This records every mutating call the full genesis process makes on that
// adapter, for a metachain node and a shard node, with staking and
// delegation in the genesis inputs.
func TestValSP259GenesisProcessWritesNoPeerState(t *testing.T) {
	scAddressBytes, _ := hex.DecodeString("00000000000000000500761b8c4a25d3979359223208b412285f635e71300102")
	stakedAddr, _ := hex.DecodeString("b00102030405060708090001020304050607080900010203040506070809000b")
	stakedAddr2, _ := hex.DecodeString("d00102030405060708090001020304050607080900010203040506070809000d")
	nodes := func(addr []byte, key byte) nodesCoordinator.GenesisNodeInfoHandler {
		return &mock.GenesisNodeInfoHandlerMock{AddressBytesValue: addr, PubKeyBytesValue: bytes.Repeat([]byte{key}, 96)}
	}
	initialNodesSetup := &mock.InitialNodesHandlerStub{
		InitialNodesInfoCalled: func() (map[uint32][]nodesCoordinator.GenesisNodeInfoHandler, map[uint32][]nodesCoordinator.GenesisNodeInfoHandler) {
			return map[uint32][]nodesCoordinator.GenesisNodeInfoHandler{
				0: {nodes(scAddressBytes, 1), nodes(stakedAddr, 2), nodes(scAddressBytes, 3), nodes(stakedAddr2, 8)},
				1: {nodes(scAddressBytes, 4), nodes(scAddressBytes, 5), nodes(stakedAddr2, 6), nodes(stakedAddr2, 7)},
			}, make(map[uint32][]nodesCoordinator.GenesisNodeInfoHandler)
		},
		MinNumberOfNodesCalled: func() uint32 { return 1 },
	}
	for _, self := range []uint32{core.MetachainShardId, 0, 1} {
		arg := createMockArgument(t, "testdata/genesisTest2.json", initialNodesSetup, big.NewInt(47000))
		coordinator, err := sharding.NewMultiShardCoordinator(2, self)
		require.NoError(t, err)
		arg.ShardCoordinator = coordinator
		writes := map[string]int{}
		peerRoot := []byte("synthetic empty peer root")
		arg.ValidatorAccounts = &stateMock.AccountsStub{
			RootHashCalled: func() ([]byte, error) { return bytes.Clone(peerRoot), nil },
			CommitCalled: func() ([]byte, error) {
				writes["Commit"]++
				return bytes.Clone(peerRoot), nil
			},
			SaveAccountCalled: func(vmcommon.AccountHandler) error {
				writes["SaveAccount"]++
				return nil
			},
			RemoveAccountCalled: func([]byte) error {
				writes["RemoveAccount"]++
				return nil
			},
			RevertToSnapshotCalled: func(int) error {
				writes["RevertToSnapshot"]++
				return nil
			},
			CommitInEpochCalled: func(uint32, uint32) ([]byte, error) {
				writes["CommitInEpoch"]++
				return bytes.Clone(peerRoot), nil
			},
			RecreateTrieCalled: func(common.RootHashHolder) error {
				writes["RecreateTrie"]++
				return nil
			},
			LoadAccountCalled: func(address []byte) (vmcommon.AccountHandler, error) {
				return accounts.NewPeerAccount(address)
			},
		}
		gbc, err := NewGenesisBlockCreator(arg)
		require.NoError(t, err)
		blocks, err := gbc.CreateGenesisBlocks()
		require.NoError(t, err, "self shard %d", self)
		require.Len(t, blocks, 3)
		require.Empty(t, writes, "self shard %d: the genesis process must not change the peer adapter", self)
		meta, ok := blocks[core.MetachainShardId].(data.MetaHeaderHandler)
		require.True(t, ok)
		require.Equal(t, peerRoot, meta.GetValidatorStatsRootHash(),
			"self shard %d: the genesis metablock takes the untouched peer root; finalizeGenesisHeaders then overwrites it", self)
	}
}
