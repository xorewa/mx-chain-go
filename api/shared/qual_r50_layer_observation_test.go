package shared

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// Each observation is a labelled test-only supplier's display result; no
// native evidence or finality decision is created. A later caller can supply
// its own source associations without changing this assembly interface.
func TestQualR50LayerSP280IndependentSourceReadback(t *testing.T) {
	kinds := []ObservationKind{"VALUE_SETTLEMENT", "VALUE_RETURN", "ECONOMIC_GAS_REFUND", "SOURCE_COMPLETION"}
	states := []ObservationState{"SETTLED", "CREDITED", "REPORTED", "COMPLETED"}
	times := []ObservationUnixMs{"100", "101", "102", "103"}
	labels := []ObservationPublicLabel{"fixture-settlement", "fixture-return", "fixture-gas", "fixture-completion"}
	items := make([]PublicObservation, len(kinds))
	for i := range kinds {
		_, o := syntheticSP280Fixture(kinds[i], states[i])
		o.Provenance.ProducerID = &labels[i]
		o.Provenance.ObservedAtMs = &times[i]
		items[i] = o
	}
	assembledAt := time.UnixMilli(250)
	report, err := AssembleObservationReportV1(ObservationAvailable, nil, items, &assembledAt)
	require.NoError(t, err)
	wire, err := EncodeObservationReport(report)
	require.NoError(t, err)
	decoded, err := DecodeObservationReport(wire)
	require.NoError(t, err)
	require.Equal(t, report, decoded)
	require.Equal(t, ObservationUnixMs("250"), *decoded.ReportedAtMs)
	for i, item := range decoded.Observations {
		require.Equal(t, kinds[i], item.Kind)
		require.Equal(t, states[i], item.State)
		require.Equal(t, labels[i], *item.Provenance.ProducerID)
		require.Equal(t, times[i], *item.Provenance.ObservedAtMs)
	}
	require.Equal(t, ObservationUInt("9007199254740993"), decoded.Observations[0].Values[0].QuantityAtomic)
	require.Equal(t, ObservationUInt("9007199254740993"), decoded.Observations[1].OriginalValues[0].QuantityAtomic)
	require.Equal(t, ObservationUInt("7"), *decoded.Observations[2].GasRefund.GasUnits)
	require.Nil(t, decoded.Observations[3].Values)
	require.Nil(t, decoded.Observations[3].GasRefund)
}
