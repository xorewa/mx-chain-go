package groups_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"math"
	"math/big"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/api"
	"github.com/multiversx/mx-chain-core-go/data/esdt"
	"github.com/multiversx/mx-chain-go/api/groups"
	"github.com/multiversx/mx-chain-go/api/mock"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/stretchr/testify/require"
)

// Upstream DTO and projection copied verbatim from 5123176d1f
// api/groups/addressGroup.go:81-94,539-572. External test package deliberately
// keeps these separate from the descendant DTO, helper and type derivation.
// ESDTNFTTokenData defines the exposed nft token data structure
type ESDTNFTTokenData struct {
	TokenIdentifier string   `json:"tokenIdentifier"`
	Balance         string   `json:"balance"`
	Type            string   `json:"type"`
	Properties      string   `json:"properties,omitempty"`
	Name            string   `json:"name,omitempty"`
	Nonce           uint64   `json:"nonce,omitempty"`
	Creator         string   `json:"creator,omitempty"`
	Royalties       string   `json:"royalties,omitempty"`
	Hash            []byte   `json:"hash,omitempty"`
	URIs            [][]byte `json:"uris,omitempty"`
	Attributes      []byte   `json:"attributes,omitempty"`
}

func buildTokenDataApiResponse(tokenIdentifier string, esdtData *esdt.ESDigitalToken) *ESDTNFTTokenData {
	tokenData := &ESDTNFTTokenData{
		TokenIdentifier: tokenIdentifier,
		Balance:         esdtData.Value.String(),
		Properties:      hex.EncodeToString(esdtData.Properties),
	}

	tokenType := core.ESDTType(esdtData.Type).String()
	if esdtData.TokenMetaData != nil {
		tokenData.Name = string(esdtData.TokenMetaData.Name)
		tokenData.Nonce = esdtData.TokenMetaData.Nonce
		tokenData.Creator = string(esdtData.TokenMetaData.Creator)
		tokenData.Royalties = big.NewInt(int64(esdtData.TokenMetaData.Royalties)).String()
		tokenData.Hash = esdtData.TokenMetaData.Hash
		tokenData.URIs = esdtData.TokenMetaData.URIs
		tokenData.Attributes = esdtData.TokenMetaData.Attributes

		tokenType = getTokenType(esdtData.GetType(), tokenData.Nonce)
	}

	tokenData.Type = tokenType

	return tokenData
}

func getTokenType(tokenType uint32, tokenNonce uint64) string {
	isNotFungible := tokenNonce != 0
	tokenTypeNotSet := isNotFungible && core.ESDTType(tokenType) == core.NonFungible
	if tokenTypeNotSet {
		return ""
	}

	return core.ESDTType(tokenType).String()
}

// Upstream balance DTO, api/groups/addressGroup.go:75-79 (renamed only
// to avoid the pre-existing esdtTokenData in addressGroup_test.go).
type upstreamBalanceTokenData struct {
	TokenIdentifier string `json:"tokenIdentifier"`
	Balance         string `json:"balance"`
	Properties      string `json:"properties"`
}

// Upstream success envelope/rendering copied verbatim from 5123176d1f
// api/shared/shared.go:37-48,59-69,101-110. Do not reuse descendant DTOs.
// GenericAPIResponse defines the structure of all responses on API endpoints
type GenericAPIResponse struct {
	Data  interface{} `json:"data"`
	Error string      `json:"error"`
	Code  ReturnCode  `json:"code"`
}

// ReturnCode defines the type defines to identify return codes
type ReturnCode string

// ReturnCodeSuccess defines a successful request
const ReturnCodeSuccess ReturnCode = "successful"

// RespondWith will respond with the generic API response
func RespondWith(c *gin.Context, status int, dataField interface{}, errMessage string, code ReturnCode) {
	c.JSON(
		status,
		GenericAPIResponse{
			Data:  dataField,
			Error: errMessage,
			Code:  code,
		},
	)
}

// RespondWithSuccess should be called when the request can be satisfied
func RespondWithSuccess(c *gin.Context, data interface{}) {
	RespondWith(
		c,
		http.StatusOK,
		data,
		"",
		ReturnCodeSuccess,
	)
}

// Render the upstream projection through the same Gin HTTP serializer, with
// the upstream list/detail/balance success bodies (addressGroup.go:414-420,
// 488-489,506-513). The candidate serves independently registered real routes.
func upstreamOrdinaryDisplayRoutes(token *esdt.ESDigitalToken, blockInfo api.BlockInfo, listID string) *gin.Engine {
	router := gin.New()
	router.GET("/address/:address/esdt", func(c *gin.Context) {
		tokens := map[string]*esdt.ESDigitalToken{
			listID:        token,
			"COIN-654321": {Type: uint32(core.Fungible), Value: big.NewInt(0)},
		}
		formattedTokens := make(map[string]*ESDTNFTTokenData)
		for tokenID, esdtData := range tokens {
			tokenData := buildTokenDataApiResponse(tokenID, esdtData)
			formattedTokens[tokenID] = tokenData
		}
		RespondWithSuccess(c, gin.H{"esdts": formattedTokens, "blockInfo": blockInfo})
	})
	router.GET("/address/:address/nft/:tokenIdentifier/nonce/:nonce", func(c *gin.Context) {
		tokenData := buildTokenDataApiResponse(c.Param("tokenIdentifier"), token)
		RespondWithSuccess(c, gin.H{"tokenData": tokenData, "blockInfo": blockInfo})
	})
	router.GET("/address/:address/esdt/:tokenIdentifier", func(c *gin.Context) {
		tokenData := upstreamBalanceTokenData{
			TokenIdentifier: c.Param("tokenIdentifier"),
			Balance:         token.Value.String(),
			Properties:      hex.EncodeToString(token.Properties),
		}
		RespondWithSuccess(c, gin.H{"tokenData": tokenData, "blockInfo": blockInfo})
	})
	return router
}

func TestQualSP218OrdinaryAPIByteIdentity(t *testing.T) {
	t.Parallel()

	const address = "erd18vankwem8vankwem8vankwem8vankwem8vankwem8vankwem8vasqsy3sd"
	const identifier = "ART-abcdef"
	const listID = identifier + "-07"
	blockInfo := api.BlockInfo{Nonce: 137, Hash: "block", RootHash: "root"}

	cfg, err := common.LoadApiConfig(filepath.Join("..", "..", "cmd", "node", "config", "api.toml"))
	require.NoError(t, err)

	families := []struct {
		name string
		kind core.ESDTType
	}{
		{"fungible", core.Fungible},
		{"legacy_nft", core.NonFungible},
		{"nft_v2", core.NonFungibleV2},
		{"sft", core.SemiFungible},
		{"meta", core.MetaFungible},
		{"dynamic_nft", core.DynamicNFT},
		{"dynamic_sft", core.DynamicSFT},
		{"dynamic_meta", core.DynamicMeta},
	}

	// Each factory creates independent slices for the reference and actual
	// facade. A mutation of the actual input cannot change the oracle.
	shapes := []struct {
		name     string
		metadata func() *esdt.MetaData
	}{
		{"nil_metadata", func() *esdt.MetaData { return nil }},
		{"empty_metadata", func() *esdt.MetaData { return &esdt.MetaData{} }},
		{"zero_royalties_nonzero_nonce_nil_slices", func() *esdt.MetaData {
			return &esdt.MetaData{Nonce: 7, Royalties: 0}
		}},
		{"zero_royalties_nonzero_nonce_empty_slices", func() *esdt.MetaData {
			return &esdt.MetaData{Nonce: 7, Royalties: 0, Hash: []byte{}, URIs: [][]byte{}, Attributes: []byte{}}
		}},
		{"max_royalties", func() *esdt.MetaData {
			return &esdt.MetaData{Nonce: 7, Royalties: math.MaxUint32}
		}},
		{"populated_ordered_uris", func() *esdt.MetaData {
			return &esdt.MetaData{Name: []byte("Café <&>"), Creator: []byte("Artist"), Nonce: 7, Royalties: 250,
				Hash: []byte{0, 1, 255}, URIs: [][]byte{[]byte("first"), nil, {}, []byte("second"), []byte("first")},
				Attributes: []byte("blue")}
		}},
		{"invalid_utf8_name", func() *esdt.MetaData {
			return &esdt.MetaData{Nonce: 7, Name: []byte{'n', 0xff, 0xc3, 'x'}, Creator: []byte("Artist")}
		}},
		{"invalid_utf8_creator", func() *esdt.MetaData {
			return &esdt.MetaData{Nonce: 7, Name: []byte("Name"), Creator: []byte{'c', 0x80, 0xff, 'x'}}
		}},
		{"invalid_utf8_attributes", func() *esdt.MetaData {
			return &esdt.MetaData{Nonce: 7, Attributes: []byte{0xff, 0x80, 0, 0xc3, 'x'}}
		}},
		{"binary_all_fields_max_royalties", func() *esdt.MetaData {
			return &esdt.MetaData{Name: []byte{0xff, '<'}, Creator: []byte{0x80, '&'}, Nonce: 7, Royalties: math.MaxUint32,
				Hash: []byte{0, 0xff}, URIs: [][]byte{nil, {}, {0xff}, {0xff}}, Attributes: []byte{0xff, 0x80, 0, 0xc3, 'x'}}
		}},
	}

	for _, family := range families {
		t.Run(family.name, func(t *testing.T) {
			for _, shape := range shapes {
				t.Run(shape.name, func(t *testing.T) {
					newToken := func() *esdt.ESDigitalToken {
						value, ok := new(big.Int).SetString("9007199254740993", 10)
						require.True(t, ok)
						return &esdt.ESDigitalToken{Type: uint32(family.kind), Value: value,
							Properties: []byte{0, 0xff}, TokenMetaData: shape.metadata()}
					}
					for _, route := range []struct {
						name, path string
						nonce      uint64
						list       bool
					}{
						{"list", "/address/" + address + "/esdt", 0, true},
						{"nft_detail", "/address/" + address + "/nft/" + identifier + "/nonce/7", 7, false},
						{"balance_detail", "/address/" + address + "/esdt/" + identifier, 0, false},
					} {
						t.Run(route.name, func(t *testing.T) {
							token := newToken()
							listCalls, detailCalls := 0, 0
							facade := &mock.FacadeStub{
								GetAllESDTTokensCalled: func(_ context.Context, addr string, _ api.AccountQueryOptions) (map[string]*esdt.ESDigitalToken, api.BlockInfo, error) {
									listCalls++
									require.Equal(t, address, addr)
									return map[string]*esdt.ESDigitalToken{
										listID:        token,
										"COIN-654321": {Type: uint32(core.Fungible), Value: big.NewInt(0)},
									}, blockInfo, nil
								},
								GetESDTDataCalled: func(addr, key string, nonce uint64, _ api.AccountQueryOptions) (*esdt.ESDigitalToken, api.BlockInfo, error) {
									detailCalls++
									require.Equal(t, address, addr)
									require.Equal(t, identifier, key)
									require.Equal(t, route.nonce, nonce)
									return token, blockInfo, nil
								},
							}
							group, err := groups.NewAddressGroup(facade)
							require.NoError(t, err)
							actual := httptest.NewRecorder()
							startWebServer(group, "address", *cfg).ServeHTTP(actual, httptest.NewRequest(http.MethodGet, route.path, nil))
							want := httptest.NewRecorder()
							upstreamOrdinaryDisplayRoutes(newToken(), blockInfo, listID).ServeHTTP(want, httptest.NewRequest(http.MethodGet, route.path, nil))

							if route.list {
								require.Equal(t, 1, listCalls)
								require.Zero(t, detailCalls)
							} else {
								require.Zero(t, listCalls)
								require.Equal(t, 1, detailCalls)
							}
							require.Equal(t, http.StatusOK, want.Code)
							require.Equal(t, want.Code, actual.Code)
							require.Equal(t, want.Header().Get("Content-Type"), actual.Header().Get("Content-Type"))
							// No JSON parsing, reserialization, or normalization.
							// Report both complete bodies on any differing byte.
							if !bytes.Equal(want.Body.Bytes(), actual.Body.Bytes()) {
								t.Errorf("DEFECT: upstream body = %q (hex %x); candidate body = %q (hex %x)",
									want.Body.Bytes(), want.Body.Bytes(), actual.Body.Bytes(), actual.Body.Bytes())
							}
						})
					}
				})
			}
		})
	}
}
