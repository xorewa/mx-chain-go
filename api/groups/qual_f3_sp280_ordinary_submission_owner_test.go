package groups

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-go/api/shared"
	"github.com/stretchr/testify/require"
)

// The actual ordinary handler's response-construction helper supplies only
// the acknowledged hash. This runs no handler, transaction, validation or
// submission; it proves data/legacy-wire compatibility only.
func TestQualF3SP280OrdinarySubmissionOwnerData(t *testing.T) {
	hash := strings.Repeat("91", 32)
	response := ordinarySubmissionAcknowledgementResponse(hash)
	wire, err := json.Marshal(response)
	require.NoError(t, err)
	want := `{"data":{"txHash":"` + hash + `"},"error":"","code":"successful"}`
	require.JSONEq(t, want, string(wire))
	ack, ok := response.Data.(ordinarySubmissionAcknowledgement)
	require.True(t, ok)
	envelope, err := presentExperimentalSubmissionAcknowledgementV1(ack, func() (*time.Time, error) { return nil, nil })
	require.NoError(t, err)
	wire, err = json.Marshal(envelope)
	require.NoError(t, err)
	report, err := shared.DecodeObservationPresentationEnvelope(wire)
	require.NoError(t, err)
	require.Len(t, report.Observations, 1)
	o := report.Observations[0]
	require.Equal(t, shared.ObservationKind("SUBMISSION"), o.Kind)
	require.Equal(t, shared.ObservationState("ACKNOWLEDGED"), o.State)
	require.Equal(t, shared.ObservationHash(hash), *o.Subject.TransactionHash)
	require.Nil(t, o.Subject.OriginalTransactionHash)
	require.Nil(t, o.FinalityBasis)
	require.Nil(t, o.GasRefund)
	require.Nil(t, o.Provenance)
	require.Nil(t, o.Values)
	require.Nil(t, o.OriginalValues)
}
