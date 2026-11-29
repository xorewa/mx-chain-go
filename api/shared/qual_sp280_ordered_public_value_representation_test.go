package shared

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestQualSP280OrderedPublicValueRepresentation(t *testing.T) {
	// These are hypothetical public presentation values, not an actual
	// settlement, return, or native source record.
	const first = `{"tokenId":"ALFA-abcdef","tokenNonce":null,"quantityAtomic":"9007199254740993","unit":"ASSET_ATOMIC"}`
	const second = `{"tokenId":"BETA-abcdef","tokenNonce":"0","quantityAtomic":"0","unit":"ASSET_ATOMIC"}`
	const originalFirst = `{"tokenId":"BETA-abcdef","tokenNonce":"18446744073709551615","quantityAtomic":"17","unit":"ASSET_ATOMIC"}`
	const originalSecond = `{"tokenId":"ALFA-abcdef","tokenNonce":null,"quantityAtomic":"9007199254740995","unit":"ASSET_ATOMIC"}`
	const header = `{"schemaVersion":"drwa-observation-v1","availability":"AVAILABLE","subject":null,
		"observations":[{"observationRef":null,"kind":"VALUE_RETURN","availability":"AVAILABLE","state":"IN_TRANSIT",
		"subject":null,"provenance":null,"finalityBasis":null,`
	const tail = `,"gasRefund":null}],"reportedAtMs":null}`

	zero := ObservationUInt64("0")
	max := ObservationUInt64("18446744073709551615")
	present := []PublicObservationValue{
		{TokenID: "ALFA-abcdef", QuantityAtomic: "9007199254740993", Unit: "ASSET_ATOMIC"},
		{TokenID: "BETA-abcdef", TokenNonce: &zero, QuantityAtomic: "0", Unit: "ASSET_ATOMIC"},
	}
	original := []PublicObservationValue{
		{TokenID: "BETA-abcdef", TokenNonce: &max, QuantityAtomic: "17", Unit: "ASSET_ATOMIC"},
		{TokenID: "ALFA-abcdef", QuantityAtomic: "9007199254740995", Unit: "ASSET_ATOMIC"},
	}

	for _, tc := range []struct {
		name                    string
		valueWire, originalWire string
		values, originals       []PublicObservationValue
	}{
		{"distinct ordered lists", "[" + first + "," + second + "]", "[" + originalFirst + "," + originalSecond + "]", present, original},
		{"known empty present; unknown original", "[]", "null", []PublicObservationValue{}, nil},
		{"unknown present; known empty original", "null", "[]", nil, []PublicObservationValue{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wire := header + `"values":` + tc.valueWire + `,"originalValues":` + tc.originalWire + tail
			report, err := DecodeObservationReport([]byte(wire))
			require.NoError(t, err)
			require.Len(t, report.Observations, 1)
			require.Equal(t, tc.values, report.Observations[0].Values)
			require.Equal(t, tc.originals, report.Observations[0].OriginalValues)

			// Exercise the real assembly and envelope on the separately
			// specified values, rather than merely re-encoding decoded data.
			observation := PublicObservation{
				Kind: "VALUE_RETURN", Availability: ObservationAvailable, State: "IN_TRANSIT",
				Values: tc.values, OriginalValues: tc.originals,
			}
			envelope, err := AssembleObservationPresentationV1(func() (*time.Time, error) { return nil, nil },
				ObservationAvailable, nil, []PublicObservation{observation})
			require.NoError(t, err)
			require.Equal(t, ReturnCodeSuccess, envelope.Code)
			encoded, err := EncodeObservationReport(report)
			require.NoError(t, err)
			require.JSONEq(t, wire, string(encoded))
			require.JSONEq(t, wire, string(envelope.Data.(json.RawMessage)))
		})
	}
}
