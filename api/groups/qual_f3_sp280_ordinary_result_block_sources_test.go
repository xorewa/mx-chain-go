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
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/api/mock"
	"github.com/multiversx/mx-chain-go/api/shared"
	"github.com/stretchr/testify/require"
)

// The existing read-only SCR endpoint displays ordered ordinary result rows.
// It cannot decide outcome, refund, origin authority or source completion.
func TestQualF3SP280OrdinaryResultListTypedSource(t *testing.T) {
	query := strings.Repeat("11", 32)
	firstHash, secondHash := strings.Repeat("22", 32), strings.Repeat("33", 32)
	explicitOriginal := strings.Repeat("44", 32)
	previous := strings.Repeat("55", 32)
	wide, ok := new(big.Int).SetString("18446744073709551617", 10)
	require.True(t, ok)
	first := &transaction.ApiSmartContractResult{
		Hash: firstHash, OriginalTxHash: explicitOriginal, PrevTxHash: previous, Value: wide, IsRefund: true,
	}
	second := &transaction.ApiSmartContractResult{Hash: secondHash, PrevTxHash: previous, Value: big.NewInt(7)}

	for _, tc := range []struct {
		name    string
		results []*transaction.ApiSmartContractResult
		want    []*shared.PublicObservationSubject
	}{
		{"ordered with duplicate", []*transaction.ApiSmartContractResult{first, second, first}, []*shared.PublicObservationSubject{
			{TransactionHash: observationTestHash(firstHash), OriginalTransactionHash: observationTestHash(explicitOriginal)},
			{TransactionHash: observationTestHash(secondHash)},
			{TransactionHash: observationTestHash(firstHash), OriginalTransactionHash: observationTestHash(explicitOriginal)},
		}},
		{"explicit empty", []*transaction.ApiSmartContractResult{}, []*shared.PublicObservationSubject{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			facade := &mock.FacadeStub{GetSCRsByTxHashCalled: func(txHash, scrHash string) ([]*transaction.ApiSmartContractResult, error) {
				calls++
				require.Equal(t, query, txHash)
				require.Equal(t, firstHash, scrHash)
				return tc.results, nil
			}}
			group, err := NewTransactionGroup(facade)
			require.NoError(t, err)
			recorder := httptest.NewRecorder()
			ctx, _ := gin.CreateTestContext(recorder)
			ctx.Request = httptest.NewRequest(http.MethodGet, "/?scrHash="+firstHash, nil)
			ctx.Params = gin.Params{{Key: "txhash", Value: query}}
			group.getScrsByTxHash(ctx)
			require.Equal(t, 1, calls)
			require.Equal(t, http.StatusOK, recorder.Code)
			wire := recorder.Body.Bytes()
			legacy, err := json.Marshal(shared.GenericAPIResponse{Data: gin.H{"scrs": tc.results}, Error: "", Code: shared.ReturnCodeSuccess})
			require.NoError(t, err)
			require.Equal(t, legacy, wire)
			before := append([]byte(nil), wire...)

			subjects, err := ObservationSubjectsFromPublicSCRQuery(wire)
			require.NoError(t, err)
			require.NotNil(t, subjects)
			require.Equal(t, tc.want, subjects)
			require.Equal(t, before, wire)
			// The admitted v1 codec can present a subject with no observation.
			for i, subject := range subjects {
				envelope, err := shared.AssembleObservationPresentationV1(func() (*time.Time, error) { return nil, nil },
					shared.ObservationUnknown, subject, nil)
				require.NoError(t, err)
				encoded, err := json.Marshal(envelope)
				require.NoError(t, err)
				decoded, err := shared.DecodeObservationPresentationEnvelope(encoded)
				require.NoError(t, err)
				require.Equal(t, tc.want[i], decoded.Subject)
				require.Equal(t, shared.ObservationUnknown, decoded.Availability)
				require.Nil(t, decoded.Observations)
				require.Nil(t, decoded.ReportedAtMs)
			}
			if len(subjects) != 0 {
				*subjects[0].TransactionHash = shared.ObservationHash("changed")
				require.Equal(t, firstHash, first.Hash)
				require.Equal(t, tc.want[2], subjects[2])
				require.Equal(t, before, wire)
			}
		})
	}
}

func observationTestHash(value string) *shared.ObservationHash {
	h := shared.ObservationHash(value)
	return &h
}

// A full block response includes explicit coordinates even when zero.
// Timestamp and other ordinary DTO values remain outside the fragment.
func TestQualF3SP280OrdinaryBlockQueryTypedCoordinates(t *testing.T) {
	hash := strings.Repeat("66", 32)
	for _, tc := range []struct {
		name         string
		block        api.Block
		nonce, round string
		shard        uint32
	}{
		{"zero coordinates", api.Block{Hash: hash, TimestampMs: 19}, "0", "0", 0},
		{"full width coordinates", api.Block{Hash: hash, Nonce: 9007199254740993, Round: 18446744073709551615,
			Shard: 4294967295, TimestampMs: 99}, "9007199254740993", "18446744073709551615", 4294967295},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			group, err := NewBlockGroup(&mock.FacadeStub{GetBlockByHashCalled: func(requested string, _ api.BlockQueryOptions) (*api.Block, error) {
				calls++
				require.Equal(t, hash, requested)
				return &tc.block, nil
			}})
			require.NoError(t, err)
			recorder := httptest.NewRecorder()
			ctx, _ := gin.CreateTestContext(recorder)
			ctx.Request = httptest.NewRequest(http.MethodGet, "/", nil)
			ctx.Params = gin.Params{{Key: "hash", Value: hash}}
			group.getBlockByHash(ctx)
			require.Equal(t, 1, calls)
			require.Equal(t, http.StatusOK, recorder.Code)
			wire := recorder.Body.Bytes()
			legacy, err := json.Marshal(shared.GenericAPIResponse{Data: gin.H{"block": &tc.block}, Error: "", Code: shared.ReturnCodeSuccess})
			require.NoError(t, err)
			require.Equal(t, legacy, wire)
			before := append([]byte(nil), wire...)
			coordinates, err := ObservationCoordinatesFromPublicBlockQuery(wire)
			require.NoError(t, err)
			nonce, round, shard := shared.ObservationUInt64(tc.nonce), shared.ObservationUInt64(tc.round), tc.shard
			require.Equal(t, &shared.PublicObservationProvenance{
				AsOfBlockHash: observationTestHash(hash), AsOfBlockNonce: &nonce, AsOfBlockRound: &round, AsOfShard: &shard,
			}, coordinates)
			tc.block.Hash = ""
			tc.block.Shard = 2
			require.Equal(t, shared.ObservationHash(hash), *coordinates.AsOfBlockHash)
			require.Equal(t, tc.shard, *coordinates.AsOfShard)
			require.Equal(t, before, wire)
		})
	}
}

// The ordinary producer distinguishes an explicitly empty list from a null
// response, and a result row's own identity from other displayed values.
// None of the following ordinary source absences identifies an outcome.
func TestQualF3SP280OrdinaryResultSourcePresence(t *testing.T) {
	hash := strings.Repeat("77", 32)
	for _, tc := range []struct {
		name    string
		results []*transaction.ApiSmartContractResult
	}{
		{"null source list", nil},
		{"row identity unavailable", []*transaction.ApiSmartContractResult{{Value: big.NewInt(7)}}},
		{"only original reported", []*transaction.ApiSmartContractResult{{OriginalTxHash: hash}}},
		{"legacy display label", []*transaction.ApiSmartContractResult{{Hash: "ordinary-display-id"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			group, err := NewTransactionGroup(&mock.FacadeStub{GetSCRsByTxHashCalled: func(_, _ string) ([]*transaction.ApiSmartContractResult, error) {
				return tc.results, nil
			}})
			require.NoError(t, err)
			recorder := httptest.NewRecorder()
			ctx, _ := gin.CreateTestContext(recorder)
			ctx.Request = httptest.NewRequest(http.MethodGet, "/?scrHash="+hash, nil)
			ctx.Params = gin.Params{{Key: "txhash", Value: hash}}
			group.getScrsByTxHash(ctx)
			require.Equal(t, http.StatusOK, recorder.Code)
			legacy, err := json.Marshal(shared.GenericAPIResponse{Data: gin.H{"scrs": tc.results}, Error: "", Code: shared.ReturnCodeSuccess})
			require.NoError(t, err)
			require.Equal(t, legacy, recorder.Body.Bytes())
			subjects, err := ObservationSubjectsFromPublicSCRQuery(recorder.Body.Bytes())
			require.ErrorIs(t, err, shared.ErrMalformedObservation)
			require.Nil(t, subjects)
		})
	}
	wire, err := json.Marshal(shared.GenericAPIResponse{Data: nil, Error: "", Code: shared.ReturnCodeSuccess})
	require.NoError(t, err)
	subjects, err := ObservationSubjectsFromPublicSCRQuery(wire)
	require.ErrorIs(t, err, shared.ErrMalformedObservation)
	require.Nil(t, subjects)
	// A missing ordinary DTO is not a row, and produces no fragment.
	subject, err := shared.ObservationSubjectFromPublicSCR(nil)
	require.NoError(t, err)
	require.Nil(t, subject)
}

func TestQualF3SP280OrdinaryBlockSourceAbsence(t *testing.T) {
	hash := strings.Repeat("88", 32)
	group, err := NewBlockGroup(&mock.FacadeStub{GetBlockByHashCalled: func(_ string, _ api.BlockQueryOptions) (*api.Block, error) {
		return nil, nil
	}})
	require.NoError(t, err)
	recorder := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(recorder)
	ctx.Request = httptest.NewRequest(http.MethodGet, "/", nil)
	ctx.Params = gin.Params{{Key: "hash", Value: hash}}
	group.getBlockByHash(ctx)
	require.Equal(t, http.StatusOK, recorder.Code)
	coordinates, err := ObservationCoordinatesFromPublicBlockQuery(recorder.Body.Bytes())
	require.ErrorIs(t, err, shared.ErrMalformedObservation)
	require.Nil(t, coordinates)
}

// All three ordinary producer routes use the same legacy full-block payload.
func TestQualF3SP280OrdinaryBlockCoordinateRoutes(t *testing.T) {
	hash := strings.Repeat("91", 32)
	source := &api.Block{Hash: hash, Nonce: 37, Round: 42, Shard: 1, TimestampMs: 19}
	facade := &mock.FacadeStub{
		GetBlockByNonceCalled: func(nonce uint64, _ api.BlockQueryOptions) (*api.Block, error) {
			require.Equal(t, source.Nonce, nonce)
			return source, nil
		},
		GetBlockByRoundCalled: func(round uint64, _ api.BlockQueryOptions) (*api.Block, error) {
			require.Equal(t, source.Round, round)
			return source, nil
		},
		GetBlockByHashCalled: func(requested string, _ api.BlockQueryOptions) (*api.Block, error) {
			require.Equal(t, hash, requested)
			return source, nil
		},
	}
	group, err := NewBlockGroup(facade)
	require.NoError(t, err)
	legacy, err := json.Marshal(shared.GenericAPIResponse{Data: gin.H{"block": source}, Error: "", Code: shared.ReturnCodeSuccess})
	require.NoError(t, err)
	nonce, round, shard := shared.ObservationUInt64("37"), shared.ObservationUInt64("42"), uint32(1)
	for _, tc := range []struct {
		key, value string
		method     func(*gin.Context)
	}{
		{"nonce", "37", group.getBlockByNonce},
		{"round", "42", group.getBlockByRound},
		{"hash", hash, group.getBlockByHash},
	} {
		t.Run(tc.key, func(t *testing.T) {
			recorder := httptest.NewRecorder()
			ctx, _ := gin.CreateTestContext(recorder)
			ctx.Request = httptest.NewRequest(http.MethodGet, "/", nil)
			ctx.Params = gin.Params{{Key: tc.key, Value: tc.value}}
			tc.method(ctx)
			require.Equal(t, http.StatusOK, recorder.Code)
			require.Equal(t, legacy, recorder.Body.Bytes())
			coordinates, err := ObservationCoordinatesFromPublicBlockQuery(recorder.Body.Bytes())
			require.NoError(t, err)
			require.Equal(t, &shared.PublicObservationProvenance{
				AsOfBlockHash: observationTestHash(hash), AsOfBlockNonce: &nonce, AsOfBlockRound: &round, AsOfShard: &shard,
			}, coordinates)
		})
	}
}
