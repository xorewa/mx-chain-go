package node_test

import (
	"context"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/api"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/node"
	"github.com/multiversx/mx-chain-go/node/mock"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	stateMock "github.com/multiversx/mx-chain-go/testscommon/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Ordinary existing account with no data trie: metadata APIs return a
// non-nil empty view. No trie leaf, mutation or token operation is involved.
func TestQualSP218Z4Broad6OrdinaryEmptyTokenViews(t *testing.T) {
	account := createAcc(testscommon.TestPubKeyAlice)
	require.Nil(t, account.DataTrie())
	accDB := &stateMock.AccountsStub{
		GetAccountWithBlockInfoCalled: func(_ []byte, _ common.RootHashHolder) (vmcommon.AccountHandler, common.BlockInfo, error) {
			return account, nil, nil
		},
	}
	repo, err := state.NewAccountsRepository(state.ArgsAccountsRepository{
		FinalStateAccountsWrapper: accDB, CurrentStateAccountsWrapper: accDB, HistoricalStateAccountsWrapper: accDB,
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
	issued, err := n.GetAllIssuedESDTs(core.FungibleESDT, context.Background())
	require.NoError(t, err)
	require.NotNil(t, issued)
	require.Empty(t, issued)
	balances, blockInfo, err := n.GetAllESDTTokens(testscommon.TestAddressAlice, api.AccountQueryOptions{}, context.Background())
	require.NoError(t, err)
	require.NotNil(t, balances)
	require.Empty(t, balances)
	require.Equal(t, api.BlockInfo{}, blockInfo)
}
