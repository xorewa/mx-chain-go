package groups_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/api"
	"github.com/multiversx/mx-chain-go/api/groups"
	"github.com/multiversx/mx-chain-go/api/mock"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/stretchr/testify/require"
)

// The typed list routes are distinct ordinary public read contracts. The
// fixture checks dispatch and the complete wire response with detached tokens,
// not registry creation, account state, transaction execution or any network.
func TestQualSP218Z5OrdinaryTypedTokenReport(t *testing.T) {
	apiConfig := config.ApiRoutesConfig{APIPackages: map[string]config.APIPackageConfig{
		"network": {Routes: []config.RouteConfig{
			{Name: "/esdts", Open: true},
			{Name: "/esdt/fungible-tokens", Open: true},
			{Name: "/esdt/semi-fungible-tokens", Open: true},
			{Name: "/esdt/non-fungible-tokens", Open: true},
			{Name: "/esdt/supply/:token", Open: true},
		}},
	}}

	for _, tc := range []struct {
		name, path, tokenType string
		tokens                []string
		wire                  string
	}{
		{"all", "/network/esdts", "", []string{"FLOW-aa11bb", "ART-bb22cc"}, `{"data":{"tokens":["FLOW-aa11bb","ART-bb22cc"]},"error":"","code":"successful"}`},
		{"fungible", "/network/esdt/fungible-tokens", "FungibleESDT", []string{"FLOW-aa11bb", "UNIT-cc33dd"}, `{"data":{"tokens":["FLOW-aa11bb","UNIT-cc33dd"]},"error":"","code":"successful"}`},
		{"semi-fungible", "/network/esdt/semi-fungible-tokens", "SemiFungibleESDT", []string{"PASS-dd44ee"}, `{"data":{"tokens":["PASS-dd44ee"]},"error":"","code":"successful"}`},
		{"non-fungible", "/network/esdt/non-fungible-tokens", "NonFungibleESDTv2", []string{"ART-bb22cc", "PIC-ee55ff"}, `{"data":{"tokens":["ART-bb22cc","PIC-ee55ff"]},"error":"","code":"successful"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			facade := &mock.FacadeStub{GetAllIssuedESDTsCalled: func(_ context.Context, tokenType string) ([]string, error) {
				calls++
				require.Equal(t, tc.tokenType, tokenType)
				return tc.tokens, nil
			}}
			group, err := groups.NewNetworkGroup(facade)
			require.NoError(t, err)
			recorder := httptest.NewRecorder()
			startWebServer(group, "network", apiConfig).ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, tc.path, nil))
			require.Equal(t, http.StatusOK, recorder.Code)
			require.Equal(t, 1, calls)
			require.JSONEq(t, tc.wire, recorder.Body.String())
		})
	}

	t.Run("supply envelope", func(t *testing.T) {
		calls := 0
		facade := &mock.FacadeStub{GetTokenSupplyCalled: func(token string) (*api.ESDTSupply, error) {
			calls++
			require.Equal(t, "FLOW-aa11bb", token)
			return &api.ESDTSupply{InitialMinted: "100", Supply: "125", Burned: "25", Minted: "50", RecomputedSupply: true}, nil
		}}
		group, err := groups.NewNetworkGroup(facade)
		require.NoError(t, err)
		recorder := httptest.NewRecorder()
		startWebServer(group, "network", apiConfig).ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/network/esdt/supply/FLOW-aa11bb", nil))
		require.Equal(t, http.StatusOK, recorder.Code)
		require.Equal(t, 1, calls)
		require.JSONEq(t, `{"data":{"initialMinted":"100","supply":"125","burned":"25","minted":"50","recomputedSupply":true},"error":"","code":"successful"}`, recorder.Body.String())
	})
}
