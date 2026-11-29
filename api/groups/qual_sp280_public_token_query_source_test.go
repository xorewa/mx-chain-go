package groups

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/api"
	"github.com/multiversx/mx-chain-go/api/shared"
	"github.com/stretchr/testify/require"
)

func TestQualSP280PublicTokenQueryPairedObservationFragments(t *testing.T) {
	hash := strings.Repeat("ab", 32)
	id := shared.ObservationTokenID("DEMO-abcdef")
	wideNonce := shared.ObservationUInt64("18446744073709551615")
	blockNonce := shared.ObservationUInt64("9007199254740993")
	blockHash := shared.ObservationHash(hash)
	for _, tc := range []struct {
		name  string
		token interface{}
		nonce *shared.ObservationUInt64
	}{
		{"fungible", esdtTokenData{TokenIdentifier: string(id), Balance: "123"}, nil},
		{"NFT with omitted nonce", ESDTNFTTokenData{TokenIdentifier: string(id), Balance: "1"}, nil},
		{"NFT with full-width nonce", ESDTNFTTokenData{TokenIdentifier: string(id), Nonce: 18446744073709551615, Balance: "1"}, &wideNonce},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Same two public DTOs and envelope keys as the existing routes;
			// no HTTP server, facade call, or ledger operation is involved.
			response := shared.GenericAPIResponse{
				Code: shared.ReturnCodeSuccess,
				Data: map[string]interface{}{"tokenData": tc.token, "blockInfo": api.BlockInfo{Hash: hash, Nonce: 9007199254740993}},
			}
			wire, err := json.Marshal(response)
			require.NoError(t, err)
			subject, provenance, err := ObservationFragmentsFromPublicTokenQuery(wire)
			require.NoError(t, err)
			require.Equal(t, &shared.PublicObservationSubject{TokenID: &id, TokenNonce: tc.nonce}, subject)
			require.Equal(t, &shared.PublicObservationProvenance{AsOfBlockHash: &blockHash, AsOfBlockNonce: &blockNonce}, provenance)
			after, err := json.Marshal(response)
			require.NoError(t, err)
			require.Equal(t, wire, after)
		})
	}
}

func TestQualSP280PublicTokenQueryAbsentCoordinates(t *testing.T) {
	response := shared.GenericAPIResponse{
		Code: shared.ReturnCodeSuccess,
		Data: map[string]interface{}{"tokenData": esdtTokenData{TokenIdentifier: "DEMO-abcdef"}, "blockInfo": api.BlockInfo{}},
	}
	wire, err := json.Marshal(response)
	require.NoError(t, err)
	subject, provenance, err := ObservationFragmentsFromPublicTokenQuery(wire)
	require.NoError(t, err)
	require.Equal(t, shared.ObservationTokenID("DEMO-abcdef"), *subject.TokenID)
	require.Nil(t, subject.TokenNonce)
	require.Nil(t, provenance)
}

func TestQualSP280PublicTokenQueryMissingData(t *testing.T) {
	for _, response := range []shared.GenericAPIResponse{
		{Code: shared.ReturnCodeInternalError, Error: "ordinary query unavailable"},
		{Code: shared.ReturnCodeSuccess, Data: nil},
		{Code: shared.ReturnCodeSuccess, Data: map[string]interface{}{"blockInfo": api.BlockInfo{}}},
		{Code: shared.ReturnCodeSuccess, Data: map[string]interface{}{"tokenData": esdtTokenData{TokenIdentifier: "DEMO-abcdef"}}},
		{Code: shared.ReturnCodeSuccess, Data: map[string]interface{}{"tokenData": esdtTokenData{}, "blockInfo": api.BlockInfo{}}},
		{Code: shared.ReturnCodeSuccess, Data: map[string]interface{}{"tokenData": esdtTokenData{TokenIdentifier: "DEMO-abcdef"}, "blockInfo": api.BlockInfo{Hash: "unavailable"}}},
	} {
		wire, err := json.Marshal(response)
		require.NoError(t, err)
		subject, provenance, err := ObservationFragmentsFromPublicTokenQuery(wire)
		require.ErrorIs(t, err, shared.ErrMalformedObservation)
		require.Nil(t, subject)
		require.Nil(t, provenance)
	}
}
