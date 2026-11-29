package shared

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestQualSP280PresentationEnvelopeProducerDecoder(t *testing.T) {
	instant := time.Unix(7, 123000000)
	clock := func() (*time.Time, error) { return &instant, nil }
	nonce := uint64(0)
	subject, err := ObservationSubjectFromPublicTokenFields("DEMO-abcdef", &nonce)
	require.NoError(t, err)

	for _, tc := range []struct {
		name         string
		availability ObservationAvailability
		observations []PublicObservation
	}{
		{"unknown", ObservationUnknown, nil},
		{"known empty", ObservationAvailable, []PublicObservation{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			envelope, err := AssembleObservationPresentationV1(clock, tc.availability, subject, tc.observations)
			require.NoError(t, err)
			wire, err := json.Marshal(envelope)
			require.NoError(t, err)

			report, err := DecodeObservationPresentationEnvelope(wire)
			require.NoError(t, err)
			require.Equal(t, ObservationVersionV1, report.SchemaVersion)
			require.Equal(t, tc.availability, report.Availability)
			require.Equal(t, subject, report.Subject)
			require.Equal(t, tc.observations, report.Observations)
			require.NotNil(t, report.ReportedAtMs)
			require.Equal(t, ObservationUnixMs("7123"), *report.ReportedAtMs)

			encoded, err := ObservationPresentationEnvelope(report)
			require.NoError(t, err)
			again, err := json.Marshal(encoded)
			require.NoError(t, err)
			require.Equal(t, wire, again)
		})
	}
}

func TestQualSP280PresentationEnvelopeVersionAndTransportSeparation(t *testing.T) {
	// A future experimental display format remains unsupported; a legacy
	// transport error does not create an observation or expose its text.
	future, err := json.Marshal(GenericAPIResponse{
		Data: map[string]string{"schemaVersion": "future-display"},
		Code: ReturnCodeSuccess,
	})
	require.NoError(t, err)
	report, err := DecodeObservationPresentationEnvelope(future)
	require.ErrorIs(t, err, ErrUnsupportedObservationVersion)
	require.Equal(t, observationLimitation(ObservationUnsupported), report)

	legacy, err := json.Marshal(GenericAPIResponse{Error: "ordinary read unavailable", Code: ReturnCodeRequestError})
	require.NoError(t, err)
	report, err = DecodeObservationPresentationEnvelope(legacy)
	require.ErrorIs(t, err, ErrMalformedObservation)
	require.Equal(t, observationLimitation(ObservationMalformed), report)

	// No received wire document is distinct from a supported empty report.
	report, err = DecodeObservationPresentationEnvelope(nil)
	require.ErrorIs(t, err, ErrMalformedObservation)
	require.Equal(t, observationLimitation(ObservationMalformed), report)
}
