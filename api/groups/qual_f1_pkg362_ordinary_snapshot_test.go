package groups_test

import (
	"fmt"
	"math/big"
	"net/http"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/api"
	"github.com/multiversx/mx-chain-core-go/data/esdt"
	"github.com/multiversx/mx-chain-go/api/groups"
	"github.com/multiversx/mx-chain-go/api/mock"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/stretchr/testify/require"
)

// The ordinary detail route displays the selected account snapshot, including
// existing creator metadata and an exact uint64 item nonce. Neither snapshot
// asserts that the metadata identifies a current role owner.
func TestQualF1Pkg362OrdinarySnapshotReadback(t *testing.T) {
	const token = "ARTS-abcdef"
	const nonce = uint64(9007199254740993)
	for _, row := range []struct {
		block   api.BlockInfo
		balance int64
	}{
		{api.BlockInfo{Nonce: 73, Hash: "ab12cd34", RootHash: "bc23de45"}, 17},
		{api.BlockInfo{Nonce: 74, Hash: "ab12cd35", RootHash: "bc23de46"}, 9},
	} {
		t.Run(fmt.Sprint(row.block.Nonce), func(t *testing.T) {
			calls := 0
			facade := &mock.FacadeStub{
				GetESDTDataCalled: func(address, identifier string, itemNonce uint64, options api.AccountQueryOptions) (*esdt.ESDigitalToken, api.BlockInfo, error) {
					calls++
					require.Equal(t, testscommon.TestAddressAlice, address)
					require.Equal(t, token, identifier)
					require.Equal(t, nonce, itemNonce)
					require.Equal(t, core.OptionalUint64{Value: row.block.Nonce, HasValue: true}, options.BlockNonce)
					return &esdt.ESDigitalToken{Type: uint32(core.SemiFungible), Value: big.NewInt(row.balance), Properties: []byte{1, 2},
						TokenMetaData: &esdt.MetaData{Nonce: nonce, Name: []byte("Edition"), Creator: []byte(testscommon.TestAddressBob), Royalties: 125,
							Hash: []byte("edition-hash"), URIs: [][]byte{[]byte("example:edition")}, Attributes: []byte("original")}}, row.block, nil
				},
			}
			var response struct {
				Code  string `json:"code"`
				Error string `json:"error"`
				Data  struct {
					Token     *groups.ESDTNFTTokenData `json:"tokenData"`
					BlockInfo api.BlockInfo            `json:"blockInfo"`
				} `json:"data"`
			}
			url := fmt.Sprintf("/address/%s/nft/%s/nonce/%d?blockNonce=%d", testscommon.TestAddressAlice, token, nonce, row.block.Nonce)
			loadAddressGroupResponse(t, facade, url, http.MethodGet, nil, &response)
			require.Equal(t, "successful", response.Code)
			require.Empty(t, response.Error)
			require.Equal(t, row.block, response.Data.BlockInfo)
			require.Equal(t, &groups.ESDTNFTTokenData{TokenIdentifier: token, Type: core.SemiFungibleESDT, Balance: fmt.Sprint(row.balance),
				Properties: "0102", Nonce: nonce, Name: "Edition", Creator: testscommon.TestAddressBob, Royalties: "125", Hash: []byte("edition-hash"),
				URIs: [][]byte{[]byte("example:edition")}, Attributes: []byte("original")}, response.Data.Token)
			require.Equal(t, 1, calls)
		})
	}
}
