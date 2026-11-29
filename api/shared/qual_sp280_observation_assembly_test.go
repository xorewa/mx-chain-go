package shared

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestQualSP280ExperimentalObservationAssemblyTime(t *testing.T) {
	epoch := time.Unix(0, 0)
	local := time.Date(1970, 1, 1, 5, 30, 1, 234999999, time.FixedZone("fixture", 19800))
	wide := time.Unix(9007199254740, 993000000)
	max := time.Unix(18446744073709551, 615999999)
	for _, tc := range []struct {
		name string
		at   *time.Time
		wire string
	}{
		{"absent", nil, "null"},
		{"epoch", &epoch, `"0"`},
		{"time zone and sub-millisecond", &local, `"1234"`},
		{"above JSON number precision", &wide, `"9007199254740993"`},
		{"maximum uint64 milliseconds", &max, `"18446744073709551615"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			report, err := AssembleObservationReportV1(ObservationUnknown, nil, nil, tc.at)
			require.NoError(t, err)
			wire, err := EncodeObservationReport(report)
			require.NoError(t, err)
			var members map[string]json.RawMessage
			require.NoError(t, json.Unmarshal(wire, &members))
			require.Equal(t, tc.wire, string(members["reportedAtMs"]))
			require.Equal(t, `"UNKNOWN"`, string(members["availability"]))
			require.Equal(t, "null", string(members["observations"]))
			decoded, err := DecodeObservationReport(wire)
			require.NoError(t, err)
			require.Equal(t, report, decoded)
		})
	}
}

func TestQualSP280ExperimentalObservationAssemblySuppliedData(t *testing.T) {
	id := ObservationTokenID("DEMO-abcdef")
	subject := &PublicObservationSubject{TokenID: &id}
	observations := []PublicObservation{{Kind: "PREFLIGHT_ADVISORY", Availability: ObservationUnknown, State: "UNKNOWN", Subject: subject}}
	report, err := AssembleObservationReportV1(ObservationAvailable, subject, observations, nil)
	require.NoError(t, err)
	require.Equal(t, ObservationReportV1{
		SchemaVersion: ObservationVersionV1,
		Availability:  ObservationAvailable,
		Subject:       subject,
		Observations:  observations,
	}, report)
	envelope, err := ObservationPresentationEnvelope(report)
	require.NoError(t, err)
	require.Equal(t, ReturnCodeSuccess, envelope.Code)
	decoded, err := DecodeObservationReport(envelope.Data.(json.RawMessage))
	require.NoError(t, err)
	require.Equal(t, report, decoded)

	// A known-empty list is explicit, not something the assembler infers.
	empty, err := AssembleObservationReportV1(ObservationAvailable, nil, []PublicObservation{}, nil)
	require.NoError(t, err)
	wire, err := EncodeObservationReport(empty)
	require.NoError(t, err)
	require.JSONEq(t, `{"schemaVersion":"drwa-observation-v1","availability":"AVAILABLE","subject":null,"observations":[],"reportedAtMs":null}`, string(wire))
}

func TestQualSP280ExperimentalObservationAssemblyInputErrors(t *testing.T) {
	beforeEpoch := time.Unix(-1, 999999999)
	afterMax := time.Unix(18446744073709551, 616000000)
	for _, at := range []time.Time{beforeEpoch, afterMax} {
		report, err := AssembleObservationReportV1(ObservationUnknown, nil, nil, &at)
		require.ErrorIs(t, err, ErrMalformedObservation)
		require.Equal(t, ObservationReportV1{}, report)
	}
	// A caller that has not supplied an observation list cannot describe it as
	// available; the assembler never fabricates an empty list on its behalf.
	report, err := AssembleObservationReportV1(ObservationAvailable, nil, nil, nil)
	require.ErrorIs(t, err, ErrMalformedObservation)
	require.Equal(t, ObservationReportV1{}, report)
}
