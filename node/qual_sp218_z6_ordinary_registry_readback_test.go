package node_test

import (
	"bytes"
	"context"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/keyValStorage"
	"github.com/multiversx/mx-chain-core-go/data/api"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/node"
	"github.com/multiversx/mx-chain-go/node/mock"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	stateMock "github.com/multiversx/mx-chain-go/testscommon/state"
	trieMock "github.com/multiversx/mx-chain-go/testscommon/trie"
	"github.com/multiversx/mx-chain-go/vm/systemSmartContracts"
)

// The ordinary registry view distinguishes public token identifiers from the
// existing non-token metadata entry. Both views are detached read-only fixtures.
func TestQualSP218Z6OrdinaryRegistryReadback(t *testing.T) {
	account := createAcc(testscommon.TestPubKeyAlice)
	accountsDB := &stateMock.AccountsStub{
		GetAccountWithBlockInfoCalled: func(_ []byte, _ common.RootHashHolder) (vmcommon.AccountHandler, common.BlockInfo, error) {
			return account, nil, nil
		},
	}
	repo, err := state.NewAccountsRepository(state.ArgsAccountsRepository{
		FinalStateAccountsWrapper:      accountsDB,
		CurrentStateAccountsWrapper:    accountsDB,
		HistoricalStateAccountsWrapper: accountsDB,
	})
	require.NoError(t, err)
	stateComponents := getDefaultStateComponents()
	stateComponents.AccountsRepo = repo
	processComponents := getDefaultProcessComponents()
	processComponents.ShardCoord = &mock.ShardCoordinatorMock{SelfShardId: core.MetachainShardId}
	n, err := node.NewNode(
		node.WithCoreComponents(getDefaultCoreComponents()),
		node.WithDataComponents(getDefaultDataComponents()),
		node.WithStateComponents(stateComponents),
		node.WithProcessComponents(processComponents),
	)
	require.NoError(t, err)

	require.Nil(t, account.DataTrie())
	empty, info, err := n.GetNFTTokenIDsRegisteredByAddress(testscommon.TestAddressAlice, api.AccountQueryOptions{}, context.Background())
	require.NoError(t, err)
	require.NotNil(t, empty)
	require.Empty(t, empty)
	require.Equal(t, api.BlockInfo{}, info)

	// esdtConfig is the native registry's non-token configuration record;
	// the encoded values below are local synthetic fixture values only.
	const tokenID = "NFT-abcdef"
	configuration, err := getMarshalizer().Marshal(&systemSmartContracts.ESDTConfig{
		OwnerAddress:       bytes.Clone(testscommon.TestPubKeyAlice),
		BaseIssuingCost:    big.NewInt(1),
		MinTokenNameLength: 10,
		MaxTokenNameLength: 20,
	})
	require.NoError(t, err)
	token, err := getMarshalizer().Marshal(&systemSmartContracts.ESDTDataV2{
		TokenName:    []byte("ordinary NFT"),
		TokenType:    []byte(core.NonFungibleESDT),
		OwnerAddress: bytes.Clone(testscommon.TestPubKeyAlice),
	})
	require.NoError(t, err)
	account.SetDataTrie(&trieMock.TrieStub{
		GetAllLeavesOnChannelCalled: func(channels *common.TrieIteratorChannels, _ context.Context, _ []byte, _ common.KeyBuilder, _ common.TrieLeafParser) error {
			go func() {
				channels.LeavesChan <- keyValStorage.NewKeyValStorage([]byte("esdtConfig"), configuration)
				channels.LeavesChan <- keyValStorage.NewKeyValStorage([]byte(tokenID), token)
				close(channels.LeavesChan)
				channels.ErrChan.Close()
			}()
			return nil
		},
		RootCalled: func() ([]byte, error) { return nil, nil },
	})

	issued, err := n.GetAllIssuedESDTs(core.NonFungibleESDT, context.Background())
	require.NoError(t, err)
	require.Equal(t, []string{tokenID}, issued)
	registered, _, err := n.GetNFTTokenIDsRegisteredByAddress(testscommon.TestAddressAlice, api.AccountQueryOptions{}, context.Background())
	require.NoError(t, err)
	require.Equal(t, []string{tokenID}, registered)
}
