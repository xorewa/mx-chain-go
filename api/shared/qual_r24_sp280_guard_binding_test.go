package shared

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// Display-only input validation. No typed native evidence or execution
// outcome is constructed by these tests.
func TestQualSP280GuardReplayBindingDisplay(t *testing.T) {
	control := observationTestReport()
	wire, err := EncodeObservationReport(control)
	require.NoError(t, err)
	decoded, err := DecodeObservationReport(wire)
	require.NoError(t, err)
	require.Equal(t, control, decoded)

	t.Run("invalid text encoding", func(t *testing.T) {
		got, err := DecodeObservationReport(append(append([]byte{}, wire...), 0xff))
		require.ErrorIs(t, err, ErrMalformedObservation)
		require.Equal(t, observationLimitation(ObservationMalformed), got)
	})
	t.Run("unknown report with nonnil collection", func(t *testing.T) {
		report := control
		report.Availability = ObservationUnknown
		got, err := EncodeObservationReport(report)
		require.ErrorIs(t, err, ErrMalformedObservation)
		require.Nil(t, got)
	})
	t.Run("nested primitive", func(t *testing.T) {
		report := control
		report.Subject = &PublicObservationSubject{TransactionHash: observationTestPtr(ObservationHash(strings.Repeat("a", 64)))}
		_, err := EncodeObservationReport(report)
		require.NoError(t, err)
		report.Subject.TransactionHash = observationTestPtr(ObservationHash("not a hash"))
		got, err := EncodeObservationReport(report)
		require.ErrorIs(t, err, ErrMalformedObservation)
		require.Nil(t, got)
	})
	t.Run("invalid collection member", func(t *testing.T) {
		report := observationTestReport(PublicObservation{Kind: "SUBMISSION", Availability: ObservationAvailable, State: "ACKNOWLEDGED"})
		_, err := EncodeObservationReport(report)
		require.NoError(t, err)
		report.Observations[0].State = "REPORTED"
		got, err := EncodeObservationReport(report)
		require.ErrorIs(t, err, ErrMalformedObservation)
		require.Nil(t, got)
	})
}

func TestQualSP280GuardReplayBindingObjectShape(t *testing.T) {
	valid := []byte(`{"label":"ordinary"}`)
	got, err := observationObject(valid)
	require.NoError(t, err)
	require.Equal(t, map[string]json.RawMessage{"label": json.RawMessage(`"ordinary"`)}, got)
	for _, tc := range []struct{ name, raw string }{
		{"array", `[]`},
		{"incomplete member", `{"label"`},
		{"incomplete value", `{"label":`},
		{"missing close", `{"label":"ordinary"`},
		{"repeated key", `{"label":"ordinary","label":"ordinary"}`},
		{"trailing object", `{"label":"ordinary"}{}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := observationObject([]byte(tc.raw))
			require.ErrorIs(t, err, ErrMalformedObservation)
			require.Nil(t, got)
		})
	}
	type shape struct {
		Label string `json:"label"`
	}
	for _, tc := range []struct {
		name, raw string
		typ       reflect.Type
	}{
		{"required structure null", "null", reflect.TypeOf(shape{})},
		{"required structure array", "[]", reflect.TypeOf(shape{})},
		{"missing field", "{}", reflect.TypeOf(shape{})},
		{"wrong list shape", "{}", reflect.TypeOf([]shape{})},
		{"wrong list element", "[null]", reflect.TypeOf([]shape{})},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := observationKnownShape([]byte(tc.raw), tc.typ)
			require.ErrorIs(t, err, ErrMalformedObservation)
			require.Nil(t, got)
		})
	}
	gotShape, err := observationKnownShape(valid, reflect.TypeOf(shape{}))
	require.NoError(t, err)
	require.JSONEq(t, string(valid), string(gotShape))
}

// These values are display fragments only. The test exercises the schema,
// not a native transfer, refund or settlement producer.
func TestQualSP280GuardReplayBindingDisplayValueUnits(t *testing.T) {
	report := observationTestReport(PublicObservation{
		Kind: "SUBMISSION", Availability: ObservationAvailable, State: "ACKNOWLEDGED",
		Values: []PublicObservationValue{{TokenID: "DEMO-abcdef", QuantityAtomic: "7", Unit: "ASSET_ATOMIC"}},
	})
	wire, err := EncodeObservationReport(report)
	require.NoError(t, err)
	decoded, err := DecodeObservationReport(wire)
	require.NoError(t, err)
	require.Equal(t, report, decoded)
	report.Observations[0].Values[0].Unit = "GAS_UNIT"
	got, err := EncodeObservationReport(report)
	require.ErrorIs(t, err, ErrMalformedObservation)
	require.Nil(t, got)
	report.Observations[0].Values[0].Unit = "ASSET_ATOMIC"
	report.Observations[0].Values[0].QuantityAtomic = "not a quantity"
	got, err = EncodeObservationReport(report)
	require.ErrorIs(t, err, ErrMalformedObservation)
	require.Nil(t, got)
}
