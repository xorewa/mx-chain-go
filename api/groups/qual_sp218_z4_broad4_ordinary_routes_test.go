package groups_test

import (
	"net/http"
	"testing"

	"github.com/multiversx/mx-chain-go/api/groups"
	"github.com/multiversx/mx-chain-go/api/mock"
	"github.com/stretchr/testify/require"
)

func TestQualSP218Z4Broad4OrdinaryValidatorEndpointInventory(t *testing.T) {
	group, err := groups.NewValidatorGroup(&mock.FacadeStub{})
	require.NoError(t, err)
	require.False(t, group.IsInterfaceNil())
	endpoints := group.GetEndpoints()
	require.Len(t, endpoints, 2)
	for _, endpoint := range endpoints {
		require.Equal(t, http.MethodGet, endpoint.Method)
		require.NotNil(t, endpoint.Handler)
	}
	require.ElementsMatch(t, []string{"/statistics", "/auction"}, []string{endpoints[0].Path, endpoints[1].Path})
}
