package node_test

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/api"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/node"
	mockState "github.com/multiversx/mx-chain-go/testscommon/state"
	"github.com/stretchr/testify/require"
)

func TestQualSP218OrdinaryAccountCodeReadback(t *testing.T) {
	wantedHash := []byte("ordinary-code-hash")
	wantedCode := []byte{0x00, 0x61, 0x73, 0x6d}
	wantedRoot := []byte{0x31, 0x32}
	calls := 0
	repo := &mockState.AccountsRepositoryStub{
		GetCodeWithBlockInfoCalled: func(hash []byte, options api.AccountQueryOptions) ([]byte, common.BlockInfo, error) {
			calls++
			require.Equal(t, wantedHash, hash)
			require.Equal(t, wantedRoot, options.BlockRootHash)
			return append([]byte(nil), wantedCode...), holders.NewBlockInfo([]byte{0x12}, 42, wantedRoot), nil
		},
	}
	stateComponents := getDefaultStateComponents()
	stateComponents.AccountsRepo = repo
	n, err := node.NewNode(node.WithCoreComponents(getDefaultCoreComponents()), node.WithStateComponents(stateComponents))
	require.NoError(t, err)

	actual, info := n.GetCode(wantedHash, api.AccountQueryOptions{BlockRootHash: wantedRoot})
	require.Equal(t, wantedCode, actual)
	require.Equal(t, api.BlockInfo{Nonce: 42, Hash: "12", RootHash: "3132"}, info)
	require.Equal(t, 1, calls)
}
