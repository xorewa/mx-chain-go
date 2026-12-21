//go:build drwa_soak_qualification

package main

import (
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// The client reads keys through the final-state key read route and refuses a
// final block that moves between its reads (after one retry).
func TestQualClaudeJ2SoakFinalStateFetcher(t *testing.T) {
	values := map[string]string{hex.EncodeToString([]byte("k1")): hex.EncodeToString([]byte("v1"))}
	moving := false
	nonce := uint64(7)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, "true", r.URL.Query().Get("onFinalBlock"))
		parts := strings.Split(r.URL.Path, "/")
		require.Equal(t, []string{"", "address", "erd1system", "key"}, parts[:4])
		if moving {
			nonce++
		}
		response := keyResponse{Code: "successful"}
		response.Data.Value = values[parts[4]]
		response.Data.BlockInfo = blockInfo{Nonce: nonce, Hash: "h", RootHash: "r"}
		_ = json.NewEncoder(w).Encode(response)
	}))
	defer server.Close()
	f := &finalStateFetcher{api: server.URL, address: "erd1system", client: server.Client()}
	v, err := f.fetch([]byte("k1"))
	require.NoError(t, err)
	require.Equal(t, []byte("v1"), v)
	v, err = f.fetch([]byte("absent"))
	require.NoError(t, err)
	require.Empty(t, v, "an absent key reads empty")
	moving = true
	_, err = f.fetch([]byte("k1"))
	require.ErrorIs(t, err, errBlockChanged)
	_, block, err := read(server.URL, "erd1system", 0, []byte("not a holder key"), 4096, server.Client())
	require.Error(t, err)
	require.Zero(t, block.Nonce, "a non-holder key is refused before any read")
}
