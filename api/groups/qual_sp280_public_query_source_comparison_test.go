package groups

import (
	"context"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/multiversx/mx-chain-core-go/data/api"
	"github.com/multiversx/mx-chain-core-go/data/esdt"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/api/mock"
	"github.com/multiversx/mx-chain-go/api/shared"
	"github.com/stretchr/testify/require"
)

func TestQualSP280PublicTokenListQueryExistingHandler(t *testing.T) {
	hash := strings.Repeat("56", 32)
	idA := shared.ObservationTokenID("ALFA-abcdef")
	idB := shared.ObservationTokenID("BETA-abcdef-09")
	nonceB := shared.ObservationUInt64("9")
	blockHash := shared.ObservationHash(hash)
	blockNonce := shared.ObservationUInt64("71")
	for _, tc := range []struct {
		name       string
		tokens     map[string]*esdt.ESDigitalToken
		block      api.BlockInfo
		want       map[string]*shared.PublicObservationSubject
		provenance *shared.PublicObservationProvenance
	}{
		{"paired list", map[string]*esdt.ESDigitalToken{
			string(idA): {Value: big.NewInt(23)},
			string(idB): {Value: big.NewInt(1), TokenMetaData: &esdt.MetaData{Nonce: 9}},
		}, api.BlockInfo{Hash: hash, Nonce: 71}, map[string]*shared.PublicObservationSubject{
			string(idA): {TokenID: &idA}, string(idB): {TokenID: &idB, TokenNonce: &nonceB},
		}, &shared.PublicObservationProvenance{AsOfBlockHash: &blockHash, AsOfBlockNonce: &blockNonce}},
		{"known empty", map[string]*esdt.ESDigitalToken{}, api.BlockInfo{}, map[string]*shared.PublicObservationSubject{}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			facade := &mock.FacadeStub{
				GetAllESDTTokensCalled: func(_ context.Context, address string, _ api.AccountQueryOptions) (map[string]*esdt.ESDigitalToken, api.BlockInfo, error) {
					calls++
					require.Equal(t, "ordinary-fixture", address)
					return tc.tokens, tc.block, nil
				},
			}
			group, err := NewAddressGroup(facade)
			require.NoError(t, err)
			writer := httptest.NewRecorder()
			ctx, _ := gin.CreateTestContext(writer)
			ctx.Request = httptest.NewRequest(http.MethodGet, "/", nil)
			ctx.Params = gin.Params{{Key: "address", Value: "ordinary-fixture"}}
			group.getAllESDTData(ctx)
			require.Equal(t, 1, calls)
			require.Equal(t, http.StatusOK, writer.Code)
			subjects, provenance, err := ObservationFragmentsFromPublicTokenListQuery(writer.Body.Bytes())
			require.NoError(t, err)
			require.Equal(t, tc.want, subjects)
			require.Equal(t, tc.provenance, provenance)
		})
	}
}

func TestQualSP280PublicTokenListQueryMissingData(t *testing.T) {
	valid := &ESDTNFTTokenData{TokenIdentifier: "DEMO-abcdef"}
	for _, data := range []interface{}{
		nil,
		map[string]interface{}{"blockInfo": api.BlockInfo{}},
		map[string]interface{}{"esdts": map[string]*ESDTNFTTokenData{}},
		map[string]interface{}{"esdts": map[string]*ESDTNFTTokenData{"absent": nil}, "blockInfo": api.BlockInfo{}},
		map[string]interface{}{"esdts": map[string]*ESDTNFTTokenData{"DEMO-abcdef": valid}, "blockInfo": api.BlockInfo{Hash: "unavailable"}},
	} {
		wire, err := json.Marshal(shared.GenericAPIResponse{Code: shared.ReturnCodeSuccess, Data: data})
		require.NoError(t, err)
		subjects, provenance, err := ObservationFragmentsFromPublicTokenListQuery(wire)
		require.ErrorIs(t, err, shared.ErrMalformedObservation)
		require.Nil(t, subjects)
		require.Nil(t, provenance)
	}
}

func TestQualSP280PublicTransactionQueryIndependentPresentationComparison(t *testing.T) {
	hash := strings.Repeat("11", 32)
	originalHash := strings.Repeat("22", 32)
	for _, tc := range []struct {
		name     string
		original string
		wantJSON string
	}{
		{"explicit original", originalHash, fmt.Sprintf("%q", originalHash)},
		{"no original despite receipt", "", "null"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			facade := &mock.FacadeStub{
				GetTransactionHandler: func(requested string, _ bool) (*transaction.ApiTransactionResult, error) {
					calls++
					require.Equal(t, hash, requested)
					return &transaction.ApiTransactionResult{
						Hash: hash, OriginalTransactionHash: tc.original,
						BlockHash: strings.Repeat("44", 32), BlockNonce: 71,
						Receipt: &transaction.ApiReceipt{TxHash: strings.Repeat("33", 32), Value: big.NewInt(7)},
					}, nil
				},
			}
			group, err := NewTransactionGroup(facade)
			require.NoError(t, err)
			writer := httptest.NewRecorder()
			ctx, _ := gin.CreateTestContext(writer)
			ctx.Request = httptest.NewRequest(http.MethodGet, "/", nil)
			ctx.Params = gin.Params{{Key: "txhash", Value: hash}}
			group.getTransaction(ctx)
			require.Equal(t, 1, calls)
			require.Equal(t, http.StatusOK, writer.Code)
			subject, err := ObservationSubjectFromPublicTransactionQuery(writer.Body.Bytes())
			require.NoError(t, err)
			report, err := shared.AssembleObservationReportV1(shared.ObservationUnknown, subject, nil, nil)
			require.NoError(t, err)
			wire, err := shared.EncodeObservationReport(report)
			require.NoError(t, err)
			// Independently specified expected wire fields; no outcome or other
			// coordinates inferred from the ordinary block/receipt metadata.
			want := fmt.Sprintf(`{"schemaVersion":"drwa-observation-v1","availability":"UNKNOWN","subject":{
				"recordRef":null,"effectRef":null,"contextRef":null,"transactionHash":%q,"originalTransactionHash":%s,
				"originalBatchId":null,"originalBatchRef":null,"tokenId":null,"tokenNonce":null,
				"holderAddress":null,"beneficiaryAddress":null,"policyVersionRef":null,"policyEpoch":null},
				"observations":null,"reportedAtMs":null}`, hash, tc.wantJSON)
			require.JSONEq(t, want, string(wire))
			decoded, err := shared.DecodeObservationReport(wire)
			require.NoError(t, err)
			require.Equal(t, report, decoded)
			presentation, err := PresentOrdinaryTransactionQueryUnknownV1(writer.Body.Bytes(), func() (*time.Time, error) {
				return nil, nil
			})
			require.NoError(t, err)
			require.Equal(t, shared.ReturnCodeSuccess, presentation.Code)
			require.JSONEq(t, want, string(presentation.Data.(json.RawMessage)))

		})
	}
}

func TestQualSP280PublicTransactionQueryMissingData(t *testing.T) {
	for _, response := range []shared.GenericAPIResponse{
		{Code: shared.ReturnCodeInternalError, Error: "ordinary response unavailable"},
		{Code: shared.ReturnCodeSuccess, Data: map[string]interface{}{}},
		{Code: shared.ReturnCodeSuccess, Data: map[string]interface{}{"transaction": &transaction.ApiTransactionResult{}}},
	} {
		wire, err := json.Marshal(response)
		require.NoError(t, err)
		subject, err := ObservationSubjectFromPublicTransactionQuery(wire)
		require.ErrorIs(t, err, shared.ErrMalformedObservation)
		require.Nil(t, subject)
	}
}
