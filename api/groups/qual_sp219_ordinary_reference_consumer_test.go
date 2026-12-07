package groups_test

import (
	"context"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/api"
	"github.com/multiversx/mx-chain-core-go/data/esdt"
	"github.com/multiversx/mx-chain-go/api/groups"
	"github.com/multiversx/mx-chain-go/api/mock"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/esdtmetadata"
	"github.com/stretchr/testify/require"
)

// New detached reference material must retain selected occurrence order through
// the configured existing ordinary address API, without a URI lookup or fetch.
func TestQualSP219OrdinaryPublicationReferenceConsumer(t *testing.T) {
	t.Parallel()
	first := esdtmetadata.PublicationReferenceID{ID: "DOC", Version: 1}
	second := esdtmetadata.PublicationReferenceID{ID: "DOC", Version: 2}
	vocabulary, ok := esdtmetadata.CompilePublicationReferenceVocabulary([]esdtmetadata.PublicationReferenceEntry{
		{Reference: first, NativeURI: []byte("urn:example:release-1")},
		{Reference: second, NativeURI: []byte("https://example.invalid/v2")},
	})
	require.True(t, ok)
	material, ok := vocabulary.EncodeOrdered([]esdtmetadata.PublicationReferenceID{second, first, second})
	require.True(t, ok)
	token := &esdt.ESDigitalToken{Type: uint32(core.SemiFungible), Value: big.NewInt(3), TokenMetaData: &esdt.MetaData{Nonce: 9, URIs: material.URIs}}
	const addr = "erd18vankwem8vankwem8vankwem8vankwem8vankwem8vankwem8vasqsy3sd"
	singleCalls, listCalls := 0, 0
	facade := &mock.FacadeStub{
		GetESDTDataCalled: func(a, id string, nonce uint64, _ api.AccountQueryOptions) (*esdt.ESDigitalToken, api.BlockInfo, error) {
			require.Equal(t, addr, a)
			require.Equal(t, "ALBUM-abcdef", id)
			require.Equal(t, uint64(9), nonce)
			singleCalls++
			return token, api.BlockInfo{}, nil
		},
		GetAllESDTTokensCalled: func(_ context.Context, a string, _ api.AccountQueryOptions) (map[string]*esdt.ESDigitalToken, api.BlockInfo, error) {
			require.Equal(t, addr, a)
			listCalls++
			return map[string]*esdt.ESDigitalToken{"ALBUM-abcdef-09": token}, api.BlockInfo{}, nil
		},
	}
	cfg, err := common.LoadApiConfig(filepath.Join("..", "..", "cmd", "node", "config", "api.toml"))
	require.NoError(t, err)
	group, err := groups.NewAddressGroup(facade)
	require.NoError(t, err)
	router := startWebServer(group, "address", *cfg)
	type displayed struct {
		Identifier string `json:"tokenIdentifier"`
		Balance    string
		Nonce      uint64
		URIs       json.RawMessage `json:"uris"`
	}
	want := `["aHR0cHM6Ly9leGFtcGxlLmludmFsaWQvdjI=","dXJuOmV4YW1wbGU6cmVsZWFzZS0x","aHR0cHM6Ly9leGFtcGxlLmludmFsaWQvdjI="]`
	for _, c := range []struct{ path, identifier string }{
		{"/address/" + addr + "/nft/ALBUM-abcdef/nonce/9", "ALBUM-abcdef"},
		{"/address/" + addr + "/esdt", "ALBUM-abcdef-09"},
	} {
		recorder := httptest.NewRecorder()
		router.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, c.path, nil))
		require.Equal(t, http.StatusOK, recorder.Code)
		var response struct {
			Data struct {
				TokenData displayed
				ESDTs     map[string]displayed
			}
			Code  string
			Error string
		}
		require.NoError(t, json.Unmarshal(recorder.Body.Bytes(), &response))
		require.Equal(t, "successful", response.Code)
		require.Empty(t, response.Error)
		actual := response.Data.TokenData
		if c.identifier == "ALBUM-abcdef-09" {
			require.Len(t, response.Data.ESDTs, 1)
			actual = response.Data.ESDTs[c.identifier]
		}
		require.Equal(t, c.identifier, actual.Identifier)
		require.Equal(t, "3", actual.Balance)
		require.Equal(t, uint64(9), actual.Nonce)
		require.JSONEq(t, want, string(actual.URIs))
	}
	require.Equal(t, 1, singleCalls)
	require.Equal(t, 1, listCalls)
}
