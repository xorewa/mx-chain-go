package groups_test

import (
	"context"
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

// Public display of existing ordinary items from one collection. Distinct
// creator labels are supplied metadata, not a creator-replacement operation or
// assertion about a current creator role, authorization, or chain history.
func TestQualSP236Z6OrdinaryCreatorMetadataReadback(t *testing.T) {
	const token = "ARTS-abcdef"
	const blockNonce = 73
	account := testscommon.TestAddressAlice
	block := api.BlockInfo{Nonce: blockNonce, Hash: "ab12cd34", RootHash: "bc23de45"}
	snapshots := []struct {
		label, identifier, creator, quantity, name, attribute string
		nonce                                                 uint64
		royalties                                             uint32
		hash                                                  []byte
		uris                                                  [][]byte
	}{
		{"earlier", token + "-05", testscommon.TestAddressAlice, "17", "Earlier edition", "first", 5, 125, []byte("earlier-hash"), [][]byte{[]byte("example:earlier-front"), []byte("example:earlier-back")}},
		{"later", token + "-06", testscommon.TestAddressBob, "9007199254740993", "Later edition", "second", 6, 250, []byte("later-hash"), [][]byte{[]byte("example:later-front"), []byte("example:later-back")}},
	}

	records := make(map[uint64]*esdt.ESDigitalToken)
	listed := make(map[string]*esdt.ESDigitalToken)
	want := make(map[string]*groups.ESDTNFTTokenData)
	for _, s := range snapshots {
		value, ok := new(big.Int).SetString(s.quantity, 10)
		require.True(t, ok)
		record := &esdt.ESDigitalToken{
			Type:       uint32(core.SemiFungible),
			Value:      value,
			Properties: []byte{1, 2},
			TokenMetaData: &esdt.MetaData{
				Nonce: s.nonce, Name: []byte(s.name), Creator: []byte(s.creator), Royalties: s.royalties,
				Hash: s.hash, URIs: s.uris, Attributes: []byte(s.attribute),
			},
		}
		records[s.nonce] = record
		listed[s.identifier] = record
		want[s.identifier] = &groups.ESDTNFTTokenData{
			TokenIdentifier: s.identifier, Type: core.SemiFungibleESDT, Balance: s.quantity, Properties: "0102",
			Name: s.name, Nonce: s.nonce, Creator: s.creator, Royalties: fmt.Sprint(s.royalties),
			Hash: s.hash, URIs: s.uris, Attributes: []byte(s.attribute),
		}
	}
	facade := &mock.FacadeStub{
		GetAllESDTTokensCalled: func(_ context.Context, address string, options api.AccountQueryOptions) (map[string]*esdt.ESDigitalToken, api.BlockInfo, error) {
			require.Equal(t, account, address)
			require.Equal(t, core.OptionalUint64{Value: blockNonce, HasValue: true}, options.BlockNonce)
			return listed, block, nil
		},
		GetESDTDataCalled: func(address, identifier string, nonce uint64, options api.AccountQueryOptions) (*esdt.ESDigitalToken, api.BlockInfo, error) {
			require.Equal(t, account, address)
			require.Equal(t, token, identifier)
			require.Equal(t, core.OptionalUint64{Value: blockNonce, HasValue: true}, options.BlockNonce)
			record, ok := records[nonce]
			require.True(t, ok)
			return record, block, nil
		},
	}
	var listResponse struct {
		Code  string `json:"code"`
		Error string `json:"error"`
		Data  struct {
			Tokens    map[string]*groups.ESDTNFTTokenData `json:"esdts"`
			BlockInfo api.BlockInfo                       `json:"blockInfo"`
		} `json:"data"`
	}
	loadAddressGroupResponse(t, facade, fmt.Sprintf("/address/%s/esdt?blockNonce=%d", account, blockNonce), http.MethodGet, nil, &listResponse)
	require.Equal(t, "successful", listResponse.Code)
	require.Empty(t, listResponse.Error)
	require.Equal(t, block, listResponse.Data.BlockInfo)
	require.Equal(t, want, listResponse.Data.Tokens)

	for _, s := range snapshots {
		t.Run(s.label, func(t *testing.T) {
			var detail struct {
				Code  string `json:"code"`
				Error string `json:"error"`
				Data  struct {
					Token     *groups.ESDTNFTTokenData `json:"tokenData"`
					BlockInfo api.BlockInfo            `json:"blockInfo"`
				} `json:"data"`
			}
			url := fmt.Sprintf("/address/%s/nft/%s/nonce/%d?blockNonce=%d", account, token, s.nonce, blockNonce)
			loadAddressGroupResponse(t, facade, url, http.MethodGet, nil, &detail)
			require.Equal(t, "successful", detail.Code)
			require.Empty(t, detail.Error)
			require.Equal(t, block, detail.Data.BlockInfo)
			expected := *want[s.identifier]
			expected.TokenIdentifier = token // The detail route names the collection.
			require.Equal(t, &expected, detail.Data.Token)
		})
	}
}
