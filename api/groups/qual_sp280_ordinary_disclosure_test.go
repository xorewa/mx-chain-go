package groups

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/api/mock"
	"github.com/multiversx/mx-chain-go/api/shared"
	"github.com/stretchr/testify/require"
)

// Part A E.19.4/E.19.6 and T34 M6/M10/M11: source-shaped TEST ONLY
// fixtures. The actual ordinary query handler retains its native response;
// only its explicitly permitted identity fields cross the experimental
// presentation boundary. Neither the handler nor this test acts on a token.
func TestQualSP280OrdinaryQueryDisclosureAndAvailability(t *testing.T) {
	const sourceDiagnostic = "synthetic-source-diagnostic"
	hash := strings.Repeat("12", 32)
	for _, tc := range []struct {
		name string
		tx   *transaction.ApiTransactionResult
		err  error
	}{
		{"readable", &transaction.ApiTransactionResult{
			Hash: hash, ReturnMessage: sourceDiagnostic, Function: "synthetic-case-label",
			Operation: "synthetic-operation", Sender: "synthetic-sender",
		}, nil},
		{"unavailable", nil, errors.New(sourceDiagnostic)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			group, err := NewTransactionGroup(&mock.FacadeStub{
				GetTransactionHandler: func(requested string, _ bool) (*transaction.ApiTransactionResult, error) {
					require.Equal(t, hash, requested)
					return tc.tx, tc.err
				},
			})
			require.NoError(t, err)
			writer := httptest.NewRecorder()
			ctx, _ := gin.CreateTestContext(writer)
			ctx.Request = httptest.NewRequest(http.MethodGet, "/", nil)
			ctx.Params = gin.Params{{Key: "txhash", Value: hash}}
			group.getTransaction(ctx)
			ordinary := writer.Body.String()
			require.Contains(t, ordinary, sourceDiagnostic)

			calls := 0
			presentation, err := PresentOrdinaryTransactionQueryUnknownV1(writer.Body.Bytes(), func() (*time.Time, error) {
				calls++
				return nil, nil
			})
			// Missing source data is never interpreted as non-execution or a
			// known-empty observation, and no source diagnostic is returned.
			if tc.err != nil {
				require.Equal(t, http.StatusInternalServerError, writer.Code)
				require.ErrorIs(t, err, shared.ErrMalformedObservation)
				require.NotContains(t, err.Error(), sourceDiagnostic)
				require.Equal(t, shared.GenericAPIResponse{}, presentation)
				require.Zero(t, calls)
				return
			}
			require.Equal(t, http.StatusOK, writer.Code)
			require.NoError(t, err)
			require.Equal(t, 1, calls)
			require.Equal(t, shared.ReturnCodeSuccess, presentation.Code)
			wire, err := json.Marshal(presentation)
			require.NoError(t, err)
			report, err := shared.DecodeObservationPresentationEnvelope(wire)
			require.NoError(t, err)
			require.Equal(t, shared.ObservationReportV1{
				SchemaVersion: "drwa-observation-v1",
				Availability:  "UNKNOWN",
				Subject:       &shared.PublicObservationSubject{TransactionHash: observationTestHash(hash)},
			}, report)
			for _, label := range []string{sourceDiagnostic, "synthetic-case-label", "synthetic-operation", "synthetic-sender"} {
				require.NotContains(t, string(wire), label)
			}
			require.Equal(t, ordinary, writer.Body.String())
		})
	}
}

// T34 M7/C30 and E.19.3: TEST ONLY retained identity supplier. An
// observation outage and subsequent read-back of that identity are distinct
// from submission. A readable ordinary transaction is still not evidence of
// regulated source acceptance, finality, or completion.
func TestQualSP280ReadOnlyRecoveryRetainsIdentity(t *testing.T) {
	hash := strings.Repeat("34", 32)
	reads := 0
	group, err := NewTransactionGroup(&mock.FacadeStub{
		GetTransactionHandler: func(requested string, _ bool) (*transaction.ApiTransactionResult, error) {
			require.Equal(t, hash, requested)
			reads++
			if reads == 1 {
				return nil, errors.New("synthetic observation unavailable")
			}
			return &transaction.ApiTransactionResult{Hash: hash, Status: "success"}, nil
		},
		SendBulkTransactionsHandler: func(_ []*transaction.Transaction) (uint64, error) {
			t.Fatal("read-only recovery must not submit a transaction")
			return 0, nil
		},
	})
	require.NoError(t, err)
	query := func() (shared.GenericAPIResponse, error) {
		writer := httptest.NewRecorder()
		ctx, _ := gin.CreateTestContext(writer)
		ctx.Request = httptest.NewRequest(http.MethodGet, "/", nil)
		ctx.Params = gin.Params{{Key: "txhash", Value: hash}}
		group.getTransaction(ctx)
		return PresentOrdinaryTransactionQueryUnknownV1(writer.Body.Bytes(), func() (*time.Time, error) {
			return nil, nil
		})
	}
	first, err := query()
	require.ErrorIs(t, err, shared.ErrMalformedObservation)
	require.Equal(t, shared.GenericAPIResponse{}, first)

	second, err := query()
	require.NoError(t, err)
	wire, err := json.Marshal(second)
	require.NoError(t, err)
	got, err := shared.DecodeObservationPresentationEnvelope(wire)
	require.NoError(t, err)
	require.Equal(t, shared.ObservationReportV1{
		SchemaVersion: "drwa-observation-v1",
		Availability:  "UNKNOWN",
		Subject:       &shared.PublicObservationSubject{TransactionHash: observationTestHash(hash)},
	}, got)
	require.Equal(t, 2, reads)
}
