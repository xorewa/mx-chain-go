package groups

import (
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/multiversx/mx-chain-core-go/data/api"
	"github.com/multiversx/mx-chain-core-go/data/esdt"
	"github.com/multiversx/mx-chain-go/api/mock"
	"github.com/multiversx/mx-chain-go/api/shared"
	"github.com/stretchr/testify/require"
)

func TestQualSP280PublicTokenQueryExistingHandlerPair(t *testing.T) {
	for _, tc := range []struct {
		name  string
		nonce uint64
	}{
		{"fungible", 0},
		{"NFT", 37},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hash := strings.Repeat("34", 32)
			calls := 0
			facade := &mock.FacadeStub{
				GetESDTDataCalled: func(_ string, token string, nonce uint64, _ api.AccountQueryOptions) (*esdt.ESDigitalToken, api.BlockInfo, error) {
					calls++
					require.Equal(t, "DEMO-abcdef", token)
					require.Equal(t, tc.nonce, nonce)
					return &esdt.ESDigitalToken{Value: big.NewInt(23), TokenMetaData: &esdt.MetaData{Nonce: tc.nonce}}, api.BlockInfo{Hash: hash, Nonce: 71}, nil
				},
			}
			group, err := NewAddressGroup(facade)
			require.NoError(t, err)
			writer := httptest.NewRecorder()
			ctx, _ := gin.CreateTestContext(writer)
			ctx.Request = httptest.NewRequest(http.MethodGet, "/", nil)
			ctx.Params = gin.Params{{Key: "address", Value: "ordinary-fixture"}, {Key: "tokenIdentifier", Value: "DEMO-abcdef"}}
			if tc.nonce == 0 {
				group.getESDTBalance(ctx)
			} else {
				ctx.Params = append(ctx.Params, gin.Param{Key: "nonce", Value: "37"})
				group.getESDTNFTData(ctx)
			}
			require.Equal(t, 1, calls)
			require.Equal(t, http.StatusOK, writer.Code)
			subject, provenance, err := ObservationFragmentsFromPublicTokenQuery(writer.Body.Bytes())
			require.NoError(t, err)
			require.Equal(t, shared.ObservationTokenID("DEMO-abcdef"), *subject.TokenID)
			if tc.nonce == 0 {
				require.Nil(t, subject.TokenNonce)
			} else {
				require.Equal(t, shared.ObservationUInt64("37"), *subject.TokenNonce)
			}
			require.Equal(t, shared.ObservationHash(hash), *provenance.AsOfBlockHash)
			require.Equal(t, shared.ObservationUInt64("71"), *provenance.AsOfBlockNonce)
			require.Nil(t, provenance.AsOfBlockRound)
			require.Nil(t, provenance.AsOfShard)
		})
	}
}
