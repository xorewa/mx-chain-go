package groups

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-go/api/shared"
	"github.com/stretchr/testify/require"
)

func TestQualSP280ExperimentalSubmissionAcknowledgementPresentation(t *testing.T) {
	// Detached public DTO fixture, exactly the ordinary txHash data shape.
	// No submission handler, transaction, network or service is invoked.
	const receiptWire = `{"txHash":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}`
	const subjectWire = `{
		"recordRef":null,"effectRef":null,"contextRef":null,
		"transactionHash":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		"originalTransactionHash":null,"originalBatchId":null,"originalBatchRef":null,
		"tokenId":null,"tokenNonce":null,"holderAddress":null,"beneficiaryAddress":null,
		"policyVersionRef":null,"policyEpoch":null}`
	for _, tc := range []struct {
		name     string
		time     *time.Time
		wantTime string
	}{
		{name: "no supplied assembly instant", wantTime: "null"},
		{name: "explicit assembly instant", time: func() *time.Time { t := time.Unix(42, 123000000); return &t }(), wantTime: `"42123"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var receipt experimentalSubmissionAcknowledgement
			require.NoError(t, json.Unmarshal([]byte(receiptWire), &receipt))
			calls := 0
			envelope, err := presentExperimentalSubmissionAcknowledgementV1(receipt, func() (*time.Time, error) {
				calls++
				return tc.time, nil
			})
			require.NoError(t, err)
			require.Equal(t, 1, calls)
			require.Equal(t, shared.ReturnCodeSuccess, envelope.Code)
			require.Empty(t, envelope.Error)
			wire := envelope.Data.(json.RawMessage)
			want := `{"schemaVersion":"drwa-observation-v1","availability":"AVAILABLE","subject":` + subjectWire + `,
				"observations":[{"observationRef":null,"kind":"SUBMISSION","availability":"AVAILABLE",
				"state":"ACKNOWLEDGED","subject":` + subjectWire + `,"provenance":null,
				"finalityBasis":null,"values":null,"originalValues":null,"gasRefund":null}],
				"reportedAtMs":` + tc.wantTime + `}`
			require.JSONEq(t, want, string(wire))
			report, err := shared.DecodeObservationReport(wire)
			require.NoError(t, err)
			require.Len(t, report.Observations, 1)
			require.Equal(t, report.Subject, report.Observations[0].Subject)
			require.Equal(t, shared.ObservationState("ACKNOWLEDGED"), report.Observations[0].State)
		})
	}
}
