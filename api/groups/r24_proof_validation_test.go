package groups_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	apiErrors "github.com/multiversx/mx-chain-go/api/errors"
	"github.com/multiversx/mx-chain-go/api/groups"
	"github.com/multiversx/mx-chain-go/api/mock"
	"github.com/multiversx/mx-chain-go/api/shared"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/stretchr/testify/require"
)

func TestR24ProofMissingPathParameters(t *testing.T) {
	facade := &mock.FacadeStub{
		GetProofCalled: func(_, _ string) (*common.GetProofResponse, error) {
			t.Fatal("invalid proof request called facade")
			return nil, nil
		},
		GetProofDataTrieCalled: func(_, _, _ string) (*common.GetProofResponse, *common.GetProofResponse, error) {
			t.Fatal("invalid data proof request called facade")
			return nil, nil, nil
		},
		GetProofCurrentRootHashCalled: func(_ string) (*common.GetProofResponse, error) {
			t.Fatal("invalid current proof request called facade")
			return nil, nil
		},
	}
	group, err := groups.NewProofGroup(facade)
	require.NoError(t, err)
	root := gin.Param{Key: "roothash", Value: "root"}
	addr := gin.Param{Key: "address", Value: "address"}
	for _, specimen := range []struct {
		path   string
		params gin.Params
		want   error
	}{
		{"/root-hash/:roothash/address/:address", nil, apiErrors.ErrValidationEmptyRootHash},
		{"/root-hash/:roothash/address/:address", gin.Params{root}, apiErrors.ErrValidationEmptyAddress},
		{"/root-hash/:roothash/address/:address/key/:key", nil, apiErrors.ErrValidationEmptyRootHash},
		{"/root-hash/:roothash/address/:address/key/:key", gin.Params{root}, apiErrors.ErrValidationEmptyAddress},
		{"/root-hash/:roothash/address/:address/key/:key", gin.Params{root, addr}, apiErrors.ErrValidationEmptyKey},
		{"/address/:address", nil, apiErrors.ErrValidationEmptyAddress},
	} {
		t.Run(specimen.path+"/"+specimen.want.Error(), func(t *testing.T) {
			for _, endpoint := range group.GetEndpoints() {
				if endpoint.Path != specimen.path {
					continue
				}
				rec := httptest.NewRecorder()
				ctx, _ := gin.CreateTestContext(rec)
				ctx.Request = httptest.NewRequest(http.MethodGet, "/", nil)
				ctx.Params = specimen.params
				endpoint.Handler(ctx)
				require.Equal(t, http.StatusBadRequest, rec.Code)
				var response shared.GenericAPIResponse
				loadResponse(rec.Body, &response)
				require.Equal(t, shared.ReturnCodeRequestError, response.Code)
				require.Contains(t, response.Error, specimen.want.Error())
				return
			}
			t.Fatal("endpoint not registered")
		})
	}
}
