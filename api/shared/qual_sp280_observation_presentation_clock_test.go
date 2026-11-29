package shared

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestQualSP280ExperimentalPresentationInjectedClock(t *testing.T) {
	first := time.Date(1970, 1, 1, 1, 0, 2, 345999999, time.FixedZone("fixture", 3600))
	second := time.Unix(3, 456000000)
	instants := []*time.Time{&first, &second, nil}
	calls := 0
	clock := func() (*time.Time, error) {
		instant := instants[calls]
		calls++
		return instant, nil
	}

	// Observation time is supplied by a different source and must not be
	// replaced by the report assembly timestamp.
	observed := ObservationUnixMs("123")
	observations := []PublicObservation{{
		Kind: "PREFLIGHT_ADVISORY", Availability: ObservationUnknown, State: "UNKNOWN",
		Provenance: &PublicObservationProvenance{ObservedAtMs: &observed},
	}}
	for i, want := range []string{`"2345"`, `"3456"`, "null"} {
		envelope, err := AssembleObservationPresentationV1(clock, ObservationAvailable, nil, observations)
		require.NoError(t, err)
		require.Equal(t, i+1, calls)
		require.Equal(t, ReturnCodeSuccess, envelope.Code)
		require.Empty(t, envelope.Error)
		wire := envelope.Data.(json.RawMessage)
		var members map[string]json.RawMessage
		require.NoError(t, json.Unmarshal(wire, &members))
		require.Equal(t, want, string(members["reportedAtMs"]))
		report, err := DecodeObservationReport(wire)
		require.NoError(t, err)
		require.Equal(t, observations, report.Observations)
	}
	require.Equal(t, ObservationUnixMs("123"), *observations[0].Provenance.ObservedAtMs)
}

func TestQualSP280ExperimentalPresentationClockErrors(t *testing.T) {
	envelope, err := AssembleObservationPresentationV1(nil, ObservationUnknown, nil, nil)
	require.ErrorIs(t, err, ErrObservationAssemblyClock)
	require.Equal(t, GenericAPIResponse{}, envelope)

	calls := 0
	failed := func() (*time.Time, error) {
		calls++
		return nil, errors.New("fixture clock error")
	}
	envelope, err = AssembleObservationPresentationV1(failed, ObservationUnknown, nil, nil)
	require.ErrorIs(t, err, ErrObservationAssemblyClock)
	require.NotContains(t, err.Error(), "fixture clock error")
	require.Equal(t, GenericAPIResponse{}, envelope)
	require.Equal(t, 1, calls)

	invalid := func() (*time.Time, error) {
		calls++
		instant := time.Unix(-1, 0)
		return &instant, nil
	}
	envelope, err = AssembleObservationPresentationV1(invalid, ObservationUnknown, nil, nil)
	require.ErrorIs(t, err, ErrMalformedObservation)
	require.Equal(t, GenericAPIResponse{}, envelope)
	require.Equal(t, 2, calls)
}
