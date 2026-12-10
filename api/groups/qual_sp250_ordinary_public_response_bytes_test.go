package groups_test

import (
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/api"
	"github.com/multiversx/mx-chain-core-go/data/esdt"
	"github.com/multiversx/mx-chain-go/api/groups"
	"github.com/multiversx/mx-chain-go/api/mock"
	"github.com/stretchr/testify/require"
)

// This positive ordinary API control is independent of registration, native
// authority, and governed-token qualification. The same fixture runs at the
// upstream pin; expected HTTP body bytes were measured on upstream 5123176d1f.
func TestQualFresh10SP250OrdinaryPublicResponseBytes(t *testing.T) {
	facade := &mock.FacadeStub{
		GetBalanceCalled: func(string, api.AccountQueryOptions) (*big.Int, api.BlockInfo, error) {
			return big.NewInt(19), api.BlockInfo{}, nil
		},
		GetESDTDataCalled: func(address string, _ string, nonce uint64, _ api.AccountQueryOptions) (*esdt.ESDigitalToken, api.BlockInfo, error) {
			value := int64(23)
			if address == "ordinaryDestination" {
				value = 31
			}
			token := &esdt.ESDigitalToken{Value: big.NewInt(value), Properties: []byte{0, 1, 0}}
			if nonce != 0 {
				token.Type = uint32(core.NonFungible)
				token.Value = big.NewInt(1)
				token.TokenMetaData = &esdt.MetaData{Nonce: nonce, Creator: []byte("ordinaryCreator")}
			}
			return token, api.BlockInfo{}, nil
		},
	}
	group, err := groups.NewAddressGroup(facade)
	require.NoError(t, err)
	server := startWebServer(group, "address", getAddressRoutesConfig())

	for _, tc := range []struct {
		name, path, value, upstreamBody string
	}{
		{"source", "/address/ordinarySource/esdt/SAMPLE-abcdef", "23", "{\"data\":{\"blockInfo\":{},\"tokenData\":{\"tokenIdentifier\":\"SAMPLE-abcdef\",\"balance\":\"23\",\"properties\":\"000100\"}},\"error\":\"\",\"code\":\"successful\"}"},
		{"destination", "/address/ordinaryDestination/esdt/SAMPLE-abcdef", "31", "{\"data\":{\"blockInfo\":{},\"tokenData\":{\"tokenIdentifier\":\"SAMPLE-abcdef\",\"balance\":\"31\",\"properties\":\"000100\"}},\"error\":\"\",\"code\":\"successful\"}"},
		{"metadata", "/address/ordinarySource/nft/ITEM-abcdef/nonce/7", "1", "{\"data\":{\"blockInfo\":{},\"tokenData\":{\"tokenIdentifier\":\"ITEM-abcdef\",\"balance\":\"1\",\"type\":\"\",\"properties\":\"000100\",\"nonce\":7,\"creator\":\"ordinaryCreator\",\"royalties\":\"0\"}},\"error\":\"\",\"code\":\"successful\"}"},
		{"balance", "/address/ordinarySource/balance", "19", "{\"data\":{\"balance\":\"19\",\"blockInfo\":{}},\"error\":\"\",\"code\":\"successful\"}"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			response := httptest.NewRecorder()
			server.ServeHTTP(response, httptest.NewRequest(http.MethodGet, tc.path, nil))
			require.Equal(t, http.StatusOK, response.Code)
			t.Logf("SP250_ORDINARY_BYTES %s %s", tc.name, base64.StdEncoding.EncodeToString(response.Body.Bytes()))
			require.Equal(t, tc.upstreamBody, response.Body.String())
			var envelope map[string]json.RawMessage
			require.NoError(t, json.Unmarshal(response.Body.Bytes(), &envelope))
			require.Contains(t, string(envelope["data"]), `"balance":"`+tc.value+`"`)
			require.Equal(t, `""`, string(envelope["error"]))
			if tc.name == "metadata" {
				require.Contains(t, string(envelope["data"]), `"nonce":7`)
				require.Contains(t, string(envelope["data"]), `"creator":"ordinaryCreator"`)
			}
		})
	}
}
