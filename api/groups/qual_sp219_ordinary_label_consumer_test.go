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

// Two valid, canonically equivalent but byte-distinct synthetic public names
// exercise the newly supplied exact candidate label codec and the existing
// configured ordinary consumer. They are not actual programme labels.
func TestQualSP219OrdinaryClosedLabelConsumer(t *testing.T) {
	t.Parallel()
	vocabulary, ok := esdtmetadata.CompileNativeLabelVocabulary([]esdtmetadata.NativeLabelEntry{
		{ID: "composed", Value: []byte("é")},
		{ID: "decomposed", Value: []byte("e\u0301")},
	})
	require.True(t, ok)
	const addr = "erd18vankwem8vankwem8vankwem8vankwem8vankwem8vankwem8vasqsy3sd"
	tokens := make(map[string]*esdt.ESDigitalToken)
	for _, c := range []struct {
		id, identifier string
		nonce          uint64
	}{
		{"composed", "ALBUM-abcdef-09", 9}, {"decomposed", "ALBUM-abcdef-0a", 10},
	} {
		label, ok := vocabulary.Encode(c.id)
		require.True(t, ok)
		tokens[c.identifier] = &esdt.ESDigitalToken{
			Type: uint32(core.SemiFungible), Value: big.NewInt(1),
			TokenMetaData: &esdt.MetaData{Nonce: c.nonce, Name: label},
		}
	}
	called := 0
	facade := &mock.FacadeStub{
		GetAllESDTTokensCalled: func(_ context.Context, a string, _ api.AccountQueryOptions) (map[string]*esdt.ESDigitalToken, api.BlockInfo, error) {
			require.Equal(t, addr, a)
			called++
			return tokens, api.BlockInfo{}, nil
		},
	}
	cfg, err := common.LoadApiConfig(filepath.Join("..", "..", "cmd", "node", "config", "api.toml"))
	require.NoError(t, err)
	group, err := groups.NewAddressGroup(facade)
	require.NoError(t, err)
	recorder := httptest.NewRecorder()
	startWebServer(group, "address", *cfg).ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/address/"+addr+"/esdt", nil))
	require.Equal(t, http.StatusOK, recorder.Code)
	require.Equal(t, 1, called)
	var response struct {
		Data struct {
			ESDTs map[string]struct {
				Name    string
				Balance string
				Nonce   uint64
			}
		}
	}
	require.NoError(t, json.Unmarshal(recorder.Body.Bytes(), &response))
	require.Len(t, response.Data.ESDTs, 2)
	first := response.Data.ESDTs["ALBUM-abcdef-09"]
	second := response.Data.ESDTs["ALBUM-abcdef-0a"]
	require.Equal(t, []byte{0xc3, 0xa9}, []byte(first.Name))
	require.Equal(t, []byte{0x65, 0xcc, 0x81}, []byte(second.Name))
	require.Equal(t, "1", first.Balance)
	require.Equal(t, "1", second.Balance)
	require.Equal(t, uint64(9), first.Nonce)
	require.Equal(t, uint64(10), second.Nonce)
	a, ok := vocabulary.Decode([]byte(first.Name))
	require.True(t, ok)
	require.Equal(t, "composed", a)
	b, ok := vocabulary.Decode([]byte(second.Name))
	require.True(t, ok)
	require.Equal(t, "decomposed", b)
}
