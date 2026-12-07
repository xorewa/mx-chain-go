package shared

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/api"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/stretchr/testify/require"
)

// TEST ONLY: the ordinary DTO readers supply public fragments. The fixture
// supplies the availability classifications independently, not by interpreting
// an absent result or an observed refund as a business outcome.
func TestQualSP280OrdinarySourceAvailabilityComposition(t *testing.T) {
	hash := strings.Repeat("12", 32)
	resultHash := strings.Repeat("34", 32)
	blockHash := strings.Repeat("56", 32)
	tx, err := ObservationSubjectFromPublicTransaction(&transaction.ApiTransactionResult{Hash: hash})
	require.NoError(t, err)
	scr, err := ObservationSubjectFromPublicSCR(&transaction.ApiSmartContractResult{
		Hash: resultHash, OriginalTxHash: hash,
	})
	require.NoError(t, err)
	absent, err := ObservationSubjectFromPublicSCR(nil)
	require.NoError(t, err)
	require.Nil(t, absent)
	provenance, err := ObservationProvenanceFromPublicBlockInfo(&api.BlockInfo{Hash: blockHash, Nonce: 9007199254740993})
	require.NoError(t, err)

	items := []PublicObservation{
		{Kind: "VALUE_RETURN", Availability: ObservationUnavailable, State: "UNAVAILABLE", Subject: absent},
		{Kind: "ECONOMIC_GAS_REFUND", Availability: ObservationAvailable, State: "REPORTED", Subject: scr, Provenance: provenance,
			GasRefund: &PublicObservationGasRefund{GasUnits: observationTestPtr(ObservationUInt("0")),
				GasUnit: observationTestPtr(ObservationUnit("GAS_UNIT")), PresentationClass: "INFORMATIONAL"}},
		{Kind: "SOURCE_COMPLETION", Availability: ObservationUnknown, State: "UNKNOWN", Subject: tx},
	}
	report, err := AssembleObservationReportV1(ObservationAvailable, tx, items, nil)
	require.NoError(t, err)
	envelope, err := ObservationPresentationEnvelope(report)
	require.NoError(t, err)
	wire, err := json.Marshal(envelope)
	require.NoError(t, err)
	decoded, err := DecodeObservationPresentationEnvelope(wire)
	require.NoError(t, err)
	require.Equal(t, report, decoded)

	// Independent wire expectations: the explicit zero is a string, absent
	// values remain null, and the result and original identities are distinct.
	var raw struct {
		Data struct {
			ReportedAtMs *string          `json:"reportedAtMs"`
			Observations []map[string]any `json:"observations"`
		} `json:"data"`
	}
	require.NoError(t, json.Unmarshal(wire, &raw))
	require.Nil(t, raw.Data.ReportedAtMs)
	require.Len(t, raw.Data.Observations, 3)
	returned, refund, completion := raw.Data.Observations[0], raw.Data.Observations[1], raw.Data.Observations[2]
	require.Equal(t, "UNAVAILABLE", returned["state"])
	require.Nil(t, returned["subject"])
	require.Nil(t, returned["values"])
	require.Nil(t, returned["gasRefund"])
	require.Equal(t, "REPORTED", refund["state"])
	require.Equal(t, "0", refund["gasRefund"].(map[string]any)["gasUnits"])
	require.Equal(t, resultHash, refund["subject"].(map[string]any)["transactionHash"])
	require.Equal(t, hash, refund["subject"].(map[string]any)["originalTransactionHash"])
	require.Equal(t, blockHash, refund["provenance"].(map[string]any)["asOfBlockHash"])
	require.Equal(t, "9007199254740993", refund["provenance"].(map[string]any)["asOfBlockNonce"])
	require.Equal(t, "UNKNOWN", completion["state"])
	require.Equal(t, hash, completion["subject"].(map[string]any)["transactionHash"])
	require.Nil(t, completion["gasRefund"])
	require.Nil(t, completion["finalityBasis"])
}
