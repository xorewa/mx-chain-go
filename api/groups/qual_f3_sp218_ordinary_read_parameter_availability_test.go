package groups

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/multiversx/mx-chain-go/api/errors"
	"github.com/multiversx/mx-chain-go/api/mock"
	"github.com/multiversx/mx-chain-go/api/shared"
	"github.com/stretchr/testify/require"
)

// Existing public read-side request contracts only. A missing ordinary
// query field has no result and does not invoke any account, token,
// migration, result, or execution owner.
func TestQualF3SP218OrdinaryReadParameterAvailability(t *testing.T) {
	facade := &mock.FacadeStub{}
	ag, err := NewAddressGroup(facade)
	require.NoError(t, err)
	ng, err := NewNetworkGroup(facade)
	require.NoError(t, err)
	tg, err := NewTransactionGroup(facade)
	require.NoError(t, err)
	bg, err := NewBlockGroup(facade)
	require.NoError(t, err)
	ib, err := NewInternalBlockGroup(facade)
	require.NoError(t, err)
	address := gin.Param{Key: "address", Value: "ordinary-address"}
	token := gin.Param{Key: "tokenIdentifier", Value: "TOK-123456"}
	nonce := gin.Param{Key: "nonce", Value: "7"}
	for _, tc := range []struct {
		name    string
		handler gin.HandlerFunc
		params  gin.Params
		query   string
		want    string
	}{
		{"account optional fields", ag.getAccount, gin.Params{address}, "?withKeys=unknown", errors.ErrCouldNotGetAccount.Error()},
		{"key not supplied", ag.getValueForKey, gin.Params{address}, "", errors.ErrEmptyKey.Error()},
		{"fungible token not selected", ag.getESDTBalance, gin.Params{address}, "", errors.ErrEmptyTokenIdentifier.Error()},
		{"token role field absent", ag.getESDTTokensWithRole, gin.Params{address}, "", errors.ErrEmptyRole.Error()},
		{"NFT token not selected", ag.getESDTNFTData, gin.Params{address, nonce}, "", errors.ErrEmptyTokenIdentifier.Error()},
		{"NFT nonce not selected", ag.getESDTNFTData, gin.Params{address, token}, "", errors.ErrNonceInvalid.Error()},
		{"migration status address absent", ag.isDataTrieMigrated, nil, "", errors.ErrEmptyAddress.Error()},
		{"migration status coordinate unavailable", ag.isDataTrieMigrated, gin.Params{address}, "?blockNonce=unknown", errors.ErrBadUrlParams.Error()},
		{"supply token not selected", ng.getESDTTokenSupply, nil, "", errors.ErrBadUrlParams.Error()},
		{"transaction selection absent", tg.getTransaction, nil, "", errors.ErrValidationEmptyTxHash.Error()},
		{"result transaction selection absent", tg.getScrsByTxHash, nil, "", errors.ErrValidationEmptyTxHash.Error()},
		{"virtual nonce address absent", tg.getVirtualNonceByAddress, nil, "", errors.ErrEmptyAddress.Error()},
		{"public block not selected", bg.getBlockByHash, nil, "", errors.ErrValidationEmptyBlockHash.Error()},
		{"raw meta block not selected", ib.getRawMetaBlockByHash, nil, "", errors.ErrValidationEmptyBlockHash.Error()},
		{"JSON meta block not selected", ib.getJSONMetaBlockByHash, nil, "", errors.ErrValidationEmptyBlockHash.Error()},
		{"raw shard block not selected", ib.getRawShardBlockByHash, nil, "", errors.ErrValidationEmptyBlockHash.Error()},
		{"JSON shard block not selected", ib.getJSONShardBlockByHash, nil, "", errors.ErrValidationEmptyBlockHash.Error()},
		{"raw miniblock not selected", ib.getRawMiniBlockByHash, nil, "", errors.ErrValidationEmptyBlockHash.Error()},
		{"JSON miniblock not selected", ib.getJSONMiniBlockByHash, nil, "", errors.ErrValidationEmptyBlockHash.Error()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			writer := httptest.NewRecorder()
			context, _ := gin.CreateTestContext(writer)
			context.Request = httptest.NewRequest(http.MethodGet, "/"+tc.query, nil)
			context.Params = tc.params
			tc.handler(context)
			require.Equal(t, http.StatusBadRequest, writer.Code)
			var view shared.GenericAPIResponse
			require.NoError(t, json.Unmarshal(writer.Body.Bytes(), &view))
			require.Equal(t, shared.ReturnCodeRequestError, view.Code)
			require.Nil(t, view.Data)
			require.Contains(t, view.Error, tc.want)
		})
	}
}
