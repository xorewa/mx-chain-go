package groups

import (
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/multiversx/mx-chain-core-go/data/api"
	"github.com/multiversx/mx-chain-core-go/data/esdt"
	"github.com/multiversx/mx-chain-go/api/mock"
	"github.com/multiversx/mx-chain-go/api/shared"
	"github.com/stretchr/testify/require"
)

func TestQualSP280OrdinaryTokenQueryUnknownPresentationComparison(t *testing.T) {
	hash := strings.Repeat("ab", 32)
	calls := 0
	facade := &mock.FacadeStub{
		GetESDTDataCalled: func(_ string, token string, nonce uint64, _ api.AccountQueryOptions) (*esdt.ESDigitalToken, api.BlockInfo, error) {
			calls++
			require.Equal(t, "DEMO-abcdef", token)
			require.Zero(t, nonce)
			return &esdt.ESDigitalToken{Value: big.NewInt(23)}, api.BlockInfo{Hash: hash, Nonce: 71}, nil
		},
	}
	group, err := NewAddressGroup(facade)
	require.NoError(t, err)
	writer := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(writer)
	ctx.Request = httptest.NewRequest(http.MethodGet, "/", nil)
	ctx.Params = gin.Params{{Key: "address", Value: "ordinary-fixture"}, {Key: "tokenIdentifier", Value: "DEMO-abcdef"}}
	group.getESDTBalance(ctx)
	require.Equal(t, 1, calls)
	require.Equal(t, http.StatusOK, writer.Code)
	subject, provenance, err := ObservationFragmentsFromPublicTokenQuery(writer.Body.Bytes())
	require.NoError(t, err)
	require.Equal(t, shared.ObservationHash(hash), *provenance.AsOfBlockHash)
	require.Equal(t, shared.ObservationUInt64("71"), *provenance.AsOfBlockNonce)

	// The paired ordinary display coordinates do not create an R86 observation.
	// With no observation supplier, the caller explicitly requests UNKNOWN.
	envelope, err := PresentOrdinaryTokenQueryUnknownV1(writer.Body.Bytes(), func() (*time.Time, error) {
		instant := time.Unix(2, 0)
		return &instant, nil
	})
	require.NoError(t, err)
	require.Equal(t, shared.ReturnCodeSuccess, envelope.Code)
	wire := envelope.Data.(json.RawMessage)
	require.JSONEq(t, `{
		"schemaVersion":"drwa-observation-v1","availability":"UNKNOWN","subject":{
			"recordRef":null,"effectRef":null,"contextRef":null,"transactionHash":null,"originalTransactionHash":null,
			"originalBatchId":null,"originalBatchRef":null,"tokenId":"DEMO-abcdef","tokenNonce":null,
			"holderAddress":null,"beneficiaryAddress":null,"policyVersionRef":null,"policyEpoch":null
		},"observations":null,"reportedAtMs":"2000"
	}`, string(wire))
	report, err := shared.DecodeObservationReport(wire)
	require.NoError(t, err)
	require.Equal(t, subject, report.Subject)
	require.Nil(t, report.Observations)
}

func TestQualSP280OrdinaryPresentationNoResponse(t *testing.T) {
	clock := func() (*time.Time, error) {
		t.Fatal("no response assembly should be attempted")
		return nil, nil
	}
	for _, present := range []func([]byte, shared.ObservationAssemblyClock) (shared.GenericAPIResponse, error){
		PresentOrdinaryTokenQueryUnknownV1,
		PresentOrdinaryTransactionQueryUnknownV1,
	} {
		envelope, err := present([]byte(`{"data":null,"error":"","code":"successful"}`), clock)
		require.ErrorIs(t, err, shared.ErrMalformedObservation)
		require.Equal(t, shared.GenericAPIResponse{}, envelope)
	}
}
