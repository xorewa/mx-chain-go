package groups

import (
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/api/mock"
	"github.com/multiversx/mx-chain-go/api/shared"
	"github.com/stretchr/testify/require"
)

func TestQualF3SP280OrdinaryEmbeddedResultSource(t *testing.T) {
	parent := strings.Repeat("12", 32)
	parentOriginal := strings.Repeat("23", 32)
	firstHash, secondHash := strings.Repeat("34", 32), strings.Repeat("45", 32)
	firstOriginal := strings.Repeat("56", 32)
	previous := strings.Repeat("67", 32)
	wide, ok := new(big.Int).SetString("9007199254740993", 10)
	require.True(t, ok)
	first := &transaction.ApiSmartContractResult{
		Hash: firstHash, OriginalTxHash: firstOriginal, PrevTxHash: previous,
		Value: wide,
	}
	second := &transaction.ApiSmartContractResult{Hash: secondHash, PrevTxHash: previous, Value: big.NewInt(2)}
	source := &transaction.ApiTransactionResult{
		Hash: parent, OriginalTransactionHash: parentOriginal,
		SmartContractResults: []*transaction.ApiSmartContractResult{second, first},
	}

	calls := 0
	group, err := NewTransactionGroup(&mock.FacadeStub{GetTransactionHandler: func(hash string, results bool) (*transaction.ApiTransactionResult, error) {
		calls++
		require.Equal(t, parent, hash)
		require.True(t, results)
		return source, nil
	}})
	require.NoError(t, err)
	writer := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(writer)
	ctx.Request = httptest.NewRequest(http.MethodGet, "/?withResults=true", nil)
	ctx.Params = gin.Params{{Key: "txhash", Value: parent}}
	group.getTransaction(ctx)
	require.Equal(t, 1, calls)
	require.Equal(t, http.StatusOK, writer.Code)

	// Exact legacy payload from the same ordinary native owner.
	legacy, err := json.Marshal(shared.GenericAPIResponse{
		Data: gin.H{"transaction": source}, Error: "", Code: shared.ReturnCodeSuccess,
	})
	require.NoError(t, err)
	require.Equal(t, legacy, writer.Body.Bytes())

	parentSubject, err := ObservationSubjectFromPublicTransactionQuery(writer.Body.Bytes())
	require.NoError(t, err)
	require.Equal(t, &shared.PublicObservationSubject{
		TransactionHash: observationTestHash(parent), OriginalTransactionHash: observationTestHash(parentOriginal),
	}, parentSubject)

	subjects, err := ObservationSubjectsFromPublicTransactionResultsQuery(writer.Body.Bytes())
	require.NoError(t, err)
	require.Equal(t, []*shared.PublicObservationSubject{
		{TransactionHash: observationTestHash(secondHash)},
		{TransactionHash: observationTestHash(firstHash), OriginalTransactionHash: observationTestHash(firstOriginal)},
	}, subjects)
	require.Equal(t, "9007199254740993", first.Value.String())
	// A detached presentation consumer does not rewrite the native producer.
	*subjects[0].TransactionHash = shared.ObservationHash("local display")
	require.Equal(t, secondHash, second.Hash)
	require.Equal(t, legacy, writer.Body.Bytes())
}

func TestQualF3SP280OrdinaryEmbeddedResultAvailability(t *testing.T) {
	parent := strings.Repeat("78", 32)
	for _, tc := range []struct {
		name        string
		withResults bool
		list        []*transaction.ApiSmartContractResult
	}{
		{"results not requested", false, nil},
		{"native empty omitted", true, []*transaction.ApiSmartContractResult{}},
		{"native result identity unavailable", true, []*transaction.ApiSmartContractResult{{Value: big.NewInt(3)}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source := &transaction.ApiTransactionResult{Hash: parent, SmartContractResults: tc.list}
			group, err := NewTransactionGroup(&mock.FacadeStub{GetTransactionHandler: func(hash string, results bool) (*transaction.ApiTransactionResult, error) {
				require.Equal(t, parent, hash)
				require.Equal(t, tc.withResults, results)
				return source, nil
			}})
			require.NoError(t, err)
			writer := httptest.NewRecorder()
			ctx, _ := gin.CreateTestContext(writer)
			url := "/"
			if tc.withResults {
				url += "?withResults=true"
			}
			ctx.Request = httptest.NewRequest(http.MethodGet, url, nil)
			ctx.Params = gin.Params{{Key: "txhash", Value: parent}}
			group.getTransaction(ctx)
			require.Equal(t, http.StatusOK, writer.Code)
			legacy, err := json.Marshal(shared.GenericAPIResponse{
				Data: gin.H{"transaction": source}, Error: "", Code: shared.ReturnCodeSuccess,
			})
			require.NoError(t, err)
			require.Equal(t, legacy, writer.Body.Bytes())
			if len(tc.list) == 0 {
				require.NotContains(t, writer.Body.String(), "smartContractResults")
			}
			parentSubject, err := ObservationSubjectFromPublicTransactionQuery(writer.Body.Bytes())
			require.NoError(t, err)
			require.Equal(t, &shared.PublicObservationSubject{TransactionHash: observationTestHash(parent)}, parentSubject)
			subjects, err := ObservationSubjectsFromPublicTransactionResultsQuery(writer.Body.Bytes())
			require.ErrorIs(t, err, shared.ErrMalformedObservation)
			require.Nil(t, subjects)
		})
	}

	// A separately supplied ordinary source-shaped envelope may explicitly
	// contain an empty list. That is distinct from the native omitempty
	// behavior above; this fixture is not claimed as an emitted handler record.
	wire, err := json.Marshal(shared.GenericAPIResponse{
		Data:  gin.H{"transaction": gin.H{"hash": parent, "smartContractResults": []interface{}{}}},
		Error: "", Code: shared.ReturnCodeSuccess,
	})
	require.NoError(t, err)
	subjects, err := ObservationSubjectsFromPublicTransactionResultsQuery(wire)
	require.NoError(t, err)
	require.NotNil(t, subjects)
	require.Empty(t, subjects)

	wire, err = json.Marshal(shared.GenericAPIResponse{Data: nil, Error: "", Code: shared.ReturnCodeSuccess})
	require.NoError(t, err)
	subjects, err = ObservationSubjectsFromPublicTransactionResultsQuery(wire)
	require.ErrorIs(t, err, shared.ErrMalformedObservation)
	require.Nil(t, subjects)
}
