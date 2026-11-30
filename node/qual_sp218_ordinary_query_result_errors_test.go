package node_test

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/api"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/node"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	mockState "github.com/multiversx/mx-chain-go/testscommon/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

func TestQualSP218OrdinaryQueryResultErrors(t *testing.T) {
	t.Run("not yet created", func(t *testing.T) {
		repo := &mockState.AccountsRepositoryStub{
			GetAccountWithBlockInfoCalled: func(_ []byte, _ api.AccountQueryOptions) (vmcommon.AccountHandler, common.BlockInfo, error) {
				return nil, nil, state.NewErrAccountNotFoundAtBlock(holders.NewBlockInfo([]byte{1}, 12, []byte{2}))
			},
		}
		stateComponents := getDefaultStateComponents()
		stateComponents.AccountsRepo = repo
		n, err := node.NewNode(node.WithCoreComponents(getDefaultCoreComponents()), node.WithStateComponents(stateComponents))
		require.NoError(t, err)
		name, info, err := n.GetUsername(testscommon.TestAddressAlice, api.AccountQueryOptions{})
		require.NoError(t, err)
		require.Empty(t, name)
		require.Equal(t, api.BlockInfo{Nonce: 12, Hash: "01", RootHash: "02"}, info)
	})
	t.Run("repository read unavailable", func(t *testing.T) {
		sentinel := errors.New("ordinary repository unavailable")
		repo := &mockState.AccountsRepositoryStub{
			GetAccountWithBlockInfoCalled: func(_ []byte, _ api.AccountQueryOptions) (vmcommon.AccountHandler, common.BlockInfo, error) {
				return nil, nil, sentinel
			},
			GetCodeWithBlockInfoCalled: func(_ []byte, _ api.AccountQueryOptions) ([]byte, common.BlockInfo, error) {
				return nil, nil, sentinel
			},
		}
		stateComponents := getDefaultStateComponents()
		stateComponents.AccountsRepo = repo
		n, err := node.NewNode(node.WithCoreComponents(getDefaultCoreComponents()), node.WithStateComponents(stateComponents))
		require.NoError(t, err)
		name, info, err := n.GetUsername(testscommon.TestAddressAlice, api.AccountQueryOptions{})
		require.ErrorIs(t, err, sentinel)
		require.Empty(t, name)
		require.Equal(t, api.BlockInfo{}, info)
		value, info, err := n.GetValueForKey(testscommon.TestAddressAlice, "6162", api.AccountQueryOptions{})
		require.ErrorIs(t, err, sentinel)
		require.Empty(t, value)
		require.Equal(t, api.BlockInfo{}, info)
		code, info := n.GetCode([]byte("ordinary-code"), api.AccountQueryOptions{})
		require.Nil(t, code)
		require.Equal(t, api.BlockInfo{}, info)
	})
}
