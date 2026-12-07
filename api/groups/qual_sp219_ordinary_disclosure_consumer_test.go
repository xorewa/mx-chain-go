package groups_test

import (
	"context"
	"crypto/sha256"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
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

// The new public development codec's bytes travel through existing ordinary
// native display and the real configured read routes. The document is an
// authored test value, not a publication or release rule.
func TestQualSP219OrdinaryDisclosureConsumer(t *testing.T) {
	t.Parallel()
	fixture := filepath.Join("..", "..", "testscommon", "testdata", "drwa", "sp219", "disclosure")
	doc, err := os.ReadFile(filepath.Join(fixture, "document.txt"))
	require.NoError(t, err)
	attrs, err := esdtmetadata.EncodeDisclosureRevision(0x0102030405060708)
	require.NoError(t, err)
	hash := sha256.Sum256(doc)
	meta := &esdt.MetaData{Nonce: 9, Attributes: attrs, Hash: hash[:]}
	measured, ok := esdtmetadata.MeasureNativeMetadataWireBounds(esdtmetadata.NativeMetadataWireBounds{
		Nonce: 9, AttributesBytes: uint64(len(attrs)), HashBytes: uint64(len(hash)),
	})
	require.True(t, ok)
	require.Equal(t, uint64(48), measured.Total)
	require.Equal(t, uint64(meta.Size()), measured.Total)
	token := &esdt.ESDigitalToken{Type: uint32(core.SemiFungible), Value: big.NewInt(3), TokenMetaData: meta}
	addr := "erd18vankwem8vankwem8vankwem8vankwem8vankwem8vankwem8vasqsy3sd"
	info := api.BlockInfo{Nonce: 172, Hash: strings.Repeat("cd", 32), RootHash: strings.Repeat("ef", 32)}
	singleCalls, listCalls := 0, 0
	f := &mock.FacadeStub{
		GetESDTDataCalled: func(a, id string, nonce uint64, _ api.AccountQueryOptions) (*esdt.ESDigitalToken, api.BlockInfo, error) {
			require.Equal(t, addr, a)
			require.Equal(t, "ALBUM-abcdef", id)
			require.Equal(t, uint64(9), nonce)
			singleCalls++
			return token, info, nil
		},
		GetAllESDTTokensCalled: func(_ context.Context, a string, _ api.AccountQueryOptions) (map[string]*esdt.ESDigitalToken, api.BlockInfo, error) {
			require.Equal(t, addr, a)
			listCalls++
			return map[string]*esdt.ESDigitalToken{"ALBUM-abcdef-09": token}, info, nil
		},
	}
	cfg, err := common.LoadApiConfig(filepath.Join("..", "..", "cmd", "node", "config", "api.toml"))
	require.NoError(t, err)
	group, err := groups.NewAddressGroup(f)
	require.NoError(t, err)
	router := startWebServer(group, "address", *cfg)
	for _, c := range []struct{ name, path string }{
		{"single", "/address/" + addr + "/nft/ALBUM-abcdef/nonce/9"},
		{"all", "/address/" + addr + "/esdt"},
	} {
		recorder := httptest.NewRecorder()
		router.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, c.path, nil))
		require.Equal(t, http.StatusOK, recorder.Code)
		want, err := os.ReadFile(filepath.Join(fixture, c.name+".json"))
		require.NoError(t, err)
		require.JSONEq(t, string(want), recorder.Body.String())
	}
	require.Equal(t, 1, singleCalls)
	require.Equal(t, 1, listCalls)
}
