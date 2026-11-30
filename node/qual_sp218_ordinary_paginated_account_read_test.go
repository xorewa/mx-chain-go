package node_test

import (
	"context"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/api"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/node"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	stateMock "github.com/multiversx/mx-chain-go/testscommon/state"
	trieMock "github.com/multiversx/mx-chain-go/testscommon/trie"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

type ordinaryPaginationRetriever struct {
	get func(int, [][]byte, common.TrieLeafParser, context.Context) (map[string]string, [][]byte, error)
}

func (r *ordinaryPaginationRetriever) GetLeaves(count int, state [][]byte, parser common.TrieLeafParser, ctx context.Context) (map[string]string, [][]byte, error) {
	return r.get(count, state, parser, ctx)
}

func (r *ordinaryPaginationRetriever) IsInterfaceNil() bool { return r == nil }

func TestQualSP218OrdinaryPaginatedAccountRead(t *testing.T) {
	address := testscommon.TestAddressAlice
	account := createAcc([]byte("ordinary account"))
	account.SetRootHash([]byte("account root"))
	account.SetDataTrie(&trieMock.TrieStub{})
	components := getDefaultStateComponents()
	components.AccountsRepo = &stateMock.AccountsRepositoryStub{
		GetAccountWithBlockInfoCalled: func(_ []byte, _ api.AccountQueryOptions) (vmcommon.AccountHandler, common.BlockInfo, error) {
			return account, holders.NewBlockInfo([]byte{0x12}, 42, []byte{0x31, 0x32}), nil
		},
	}
	ctx := context.Background()
	backendErr := errors.New("ordinary page unavailable")
	calls := 0
	components.LeavesRetriever = &ordinaryPaginationRetriever{get: func(count int, cursor [][]byte, parser common.TrieLeafParser, actualCtx context.Context) (map[string]string, [][]byte, error) {
		calls++
		require.Equal(t, 1, count)
		require.NotNil(t, parser)
		require.Equal(t, ctx, actualCtx)
		switch calls {
		case 1:
			require.Equal(t, [][]byte{[]byte("account root")}, cursor)
			return map[string]string{"6b31": "7631"}, [][]byte{[]byte("next page")}, nil
		case 2:
			require.Equal(t, [][]byte{[]byte("next page")}, cursor)
			return map[string]string{"6b32": "7632"}, nil, nil
		default:
			return nil, nil, backendErr
		}
	}}
	n, err := node.NewNode(node.WithCoreComponents(getDefaultCoreComponents()), node.WithStateComponents(components))
	require.NoError(t, err)
	wantBlock := api.BlockInfo{Nonce: 42, Hash: "12", RootHash: "3132"}
	page, next, block, err := n.IterateKeys(address, 1, nil, api.AccountQueryOptions{}, ctx)
	require.NoError(t, err)
	require.Equal(t, map[string]string{"6b31": "7631"}, page)
	require.Equal(t, wantBlock, block)
	page, next, block, err = n.IterateKeys(address, 1, next, api.AccountQueryOptions{}, ctx)
	require.NoError(t, err)
	require.Equal(t, map[string]string{"6b32": "7632"}, page)
	require.Empty(t, next)
	require.Equal(t, wantBlock, block)
	page, next, block, err = n.IterateKeys(address, 1, nil, api.AccountQueryOptions{}, ctx)
	require.ErrorIs(t, err, backendErr)
	require.Nil(t, page)
	require.Nil(t, next)
	require.Equal(t, api.BlockInfo{}, block)
	account.SetDataTrie(nil)
	page, next, block, err = n.IterateKeys(address, 1, nil, api.AccountQueryOptions{}, ctx)
	require.NoError(t, err)
	require.Empty(t, page)
	require.Nil(t, next)
	require.Equal(t, wantBlock, block)
	require.Equal(t, 3, calls)
}

func TestQualSP218OrdinaryPaginatedAccountReadMissing(t *testing.T) {
	components := getDefaultStateComponents()
	blockRecord := holders.NewBlockInfo([]byte{0x12}, 42, []byte{0x31, 0x32})
	var repoErr error = state.NewErrAccountNotFoundAtBlock(blockRecord)
	components.AccountsRepo = &stateMock.AccountsRepositoryStub{
		GetAccountWithBlockInfoCalled: func(_ []byte, _ api.AccountQueryOptions) (vmcommon.AccountHandler, common.BlockInfo, error) {
			return nil, nil, repoErr
		},
	}
	n, err := node.NewNode(node.WithCoreComponents(getDefaultCoreComponents()), node.WithStateComponents(components))
	require.NoError(t, err)
	page, cursor, block, err := n.IterateKeys(testscommon.TestAddressAlice, 1, nil, api.AccountQueryOptions{}, context.Background())
	require.NoError(t, err)
	require.NotNil(t, page)
	require.Empty(t, page)
	require.Nil(t, cursor)
	require.Equal(t, api.BlockInfo{Nonce: 42, Hash: "12", RootHash: "3132"}, block)
	expected := errors.New("ordinary account reader unavailable")
	repoErr = expected
	page, cursor, block, err = n.IterateKeys(testscommon.TestAddressAlice, 1, nil, api.AccountQueryOptions{}, context.Background())
	require.ErrorIs(t, err, expected)
	require.Nil(t, page)
	require.Nil(t, cursor)
	require.Equal(t, api.BlockInfo{}, block)
}
