package shared

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestQualSP280ExperimentalObservationAssemblySnapshot(t *testing.T) {
	// Synthetic public display DTOs, not native evidence or a real outcome.
	token := ObservationTokenID("DEMO-abcdef")
	nonce := ObservationUInt64("9007199254740993")
	label := ObservationPublicLabel("example-display")
	subject := &PublicObservationSubject{TokenID: &token, TokenNonce: &nonce}
	provenance := &PublicObservationProvenance{ProducerID: &label}
	values := []PublicObservationValue{
		{TokenID: token, TokenNonce: &nonce, QuantityAtomic: "1000000000000000000000000000000", Unit: "ASSET_ATOMIC"},
		{TokenID: token, QuantityAtomic: "0", Unit: "ASSET_ATOMIC"},
	}
	observations := []PublicObservation{
		{Kind: "VALUE_RETURN", Availability: ObservationAvailable, State: "IN_TRANSIT", Subject: subject, Provenance: provenance, OriginalValues: values},
		{Kind: "PREFLIGHT_ADVISORY", Availability: ObservationAvailable, State: "INDETERMINATE", Subject: subject},
	}
	at := time.Unix(1, 234000000)
	report, err := AssembleObservationReportV1(ObservationAvailable, subject, observations, &at)
	require.NoError(t, err)
	envelope, err := AssembleObservationPresentationV1(func() (*time.Time, error) { return &at, nil }, ObservationAvailable, subject, observations)
	require.NoError(t, err)

	// The caller may reuse its DTOs after assembly completes.
	token = "NEXT-abcdef"
	nonce = "7"
	label = "next-display"
	values[0].QuantityAtomic = "21"
	observations[1].Kind = "SOURCE_COMPLETION"
	at = time.Unix(2, 0)

	require.Equal(t, "DEMO-abcdef", string(*report.Subject.TokenID))
	require.Equal(t, "9007199254740993", string(*report.Subject.TokenNonce))
	require.Equal(t, "1234", string(*report.ReportedAtMs))
	require.Len(t, report.Observations, 2)
	first := report.Observations[0]
	require.Equal(t, ObservationKind("VALUE_RETURN"), first.Kind)
	require.Equal(t, ObservationState("IN_TRANSIT"), first.State)
	require.Equal(t, "DEMO-abcdef", string(*first.Subject.TokenID))
	require.Equal(t, "example-display", string(*first.Provenance.ProducerID))
	require.Nil(t, first.Values)
	require.Len(t, first.OriginalValues, 2)
	require.Equal(t, "1000000000000000000000000000000", string(first.OriginalValues[0].QuantityAtomic))
	require.Equal(t, "9007199254740993", string(*first.OriginalValues[0].TokenNonce))
	require.Equal(t, "0", string(first.OriginalValues[1].QuantityAtomic))
	require.Nil(t, first.OriginalValues[1].TokenNonce)
	require.Equal(t, ObservationKind("PREFLIGHT_ADVISORY"), report.Observations[1].Kind)
	require.Equal(t, "DEMO-abcdef", string(*report.Observations[1].Subject.TokenID))

	wire, err := EncodeObservationReport(report)
	require.NoError(t, err)
	require.Equal(t, ReturnCodeSuccess, envelope.Code)
	require.Equal(t, json.RawMessage(wire), envelope.Data)

	// Changing the returned report cannot modify the caller's original values.
	*report.Subject.TokenID = "COPY-abcdef"
	*first.Provenance.ProducerID = "copy-display"
	first.OriginalValues[0].QuantityAtomic = "33"
	require.Equal(t, ObservationTokenID("NEXT-abcdef"), token)
	require.Equal(t, ObservationPublicLabel("next-display"), label)
	require.Equal(t, ObservationUInt("21"), values[0].QuantityAtomic)
	require.Equal(t, json.RawMessage(wire), envelope.Data)
}
