package shared

import (
	"math"
	"strconv"
	"testing"

	"github.com/stretchr/testify/require"
)

// A test-scoped, independently supplied inclusive freshness window. Exercise
// positive endpoints as well as the middle without selecting a production
// time source, native finality or freshness service target.
func TestQualR50SP280PositiveFreshnessBoundary(t *testing.T) {
	for _, row := range []struct {
		kind  ObservationKind
		state ObservationState
	}{
		{"SUBMISSION", "ACKNOWLEDGED"},
		{"SUBMISSION", "SOURCE_ACCEPTED"},
		{"PROVISIONAL_EXECUTION", "OBSERVED"},
		{"CANONICAL_FINALITY", "FINALIZED"},
		{"VALUE_SETTLEMENT", "SETTLED"},
		{"VALUE_RETURN", "GENERATED"},
		{"VALUE_RETURN", "IN_TRANSIT"},
		{"VALUE_RETURN", "CREDITED"},
		{"ECONOMIC_GAS_REFUND", "REPORTED"},
		{"SOURCE_COMPLETION", "COMPLETED"},
	} {
		t.Run(string(row.kind)+"/"+string(row.state), func(t *testing.T) {
			context, observation := syntheticSP280Fixture(row.kind, row.state)
			context.EarliestUnixMs = 0
			context.LatestUnixMs = math.MaxUint64
			for _, instant := range []uint64{0, 9007199254740993, math.MaxUint64} {
				label := ObservationUnixMs(strconv.FormatUint(instant, 10))
				observation.Provenance.ObservedAtMs = &label
				wire, err := ProduceSyntheticObservationV1(context, observation)
				require.NoError(t, err)
				readback, err := DecodeSyntheticObservationV1(context, wire)
				require.NoError(t, err)
				require.Equal(t, observation, readback.Observation)
				require.Equal(t, label, *readback.Observation.Provenance.ObservedAtMs)
				require.Equal(t, context.Domain, readback.Domain)
			}
		})
	}
}
