package node_test

import (
	"encoding/json"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/api"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/node"
	"github.com/multiversx/mx-chain-go/testscommon"
	stateMock "github.com/multiversx/mx-chain-go/testscommon/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Ordinary account display facts and the selected block coordinate remain
// distinct read-only DTOs. Neither readback attests privileged suitability,
// canonicality or authority, and no live account is used.
func TestQualSP230Z7OrdinaryAccountFactReadback(t *testing.T) {
	for _, tc := range []struct {
		name               string
		codeHash, metadata []byte
	}{
		{name: "ordinary_no_code"},
		{name: "ordinary_metadata", codeHash: []byte("code hash"), metadata: []byte("metadata")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			account := createAcc(testscommon.TestPubKeyBob)
			require.NoError(t, account.AddToBalance(big.NewInt(1)))
			account.IncreaseNonce(2)
			account.AddToDeveloperReward(big.NewInt(37))
			account.SetRootHash([]byte("root hash"))
			if len(tc.codeHash) != 0 {
				account.SetCodeHash(tc.codeHash)
				account.SetCodeMetadata(tc.metadata)
			}
			query := api.AccountQueryOptions{BlockRootHash: []byte("root")}
			reads := 0
			components := getDefaultStateComponents()
			components.AccountsRepo = &stateMock.AccountsRepositoryStub{
				GetAccountWithBlockInfoCalled: func(address []byte, options api.AccountQueryOptions) (vmcommon.AccountHandler, common.BlockInfo, error) {
					reads++
					require.Equal(t, testscommon.TestPubKeyBob, address)
					require.Equal(t, query, options)
					return account, dummyBlockInfo.forProcessing(), nil
				},
			}
			n, err := node.NewNode(node.WithCoreComponents(getDefaultCoreComponents()), node.WithStateComponents(components))
			require.NoError(t, err)
			got, block, err := n.GetAccount(testscommon.TestAddressBob, query)
			require.NoError(t, err)
			require.Equal(t, 1, reads)
			check := func(a api.AccountResponse, b api.BlockInfo) {
				require.Equal(t, testscommon.TestAddressBob, a.Address)
				require.Equal(t, uint64(2), a.Nonce)
				require.Equal(t, "1", a.Balance)
				require.Equal(t, "37", a.DeveloperReward)
				require.Equal(t, []byte("root hash"), a.RootHash)
				if len(tc.codeHash) == 0 {
					require.Empty(t, a.CodeHash)
					require.Empty(t, a.CodeMetadata)
				} else {
					require.Equal(t, tc.codeHash, a.CodeHash)
					require.Equal(t, tc.metadata, a.CodeMetadata)
				}
				require.Equal(t, dummyBlockInfo.apiResult(), b)
				require.NotEqual(t, a.Nonce, b.Nonce)
			}
			check(got, block)
			type queryResponse struct {
				Account api.AccountResponse `json:"account"`
				Block   api.BlockInfo       `json:"blockInfo"`
			}
			raw, err := json.Marshal(queryResponse{got, block})
			require.NoError(t, err)
			var decoded queryResponse
			require.NoError(t, json.Unmarshal(raw, &decoded))
			check(decoded.Account, decoded.Block)
		})
	}
}
