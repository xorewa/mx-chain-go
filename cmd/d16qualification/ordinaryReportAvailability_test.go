//go:build drwa_d16_qualification

package main

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-go/process/drwa/d16qualification"
	"github.com/stretchr/testify/require"
)

func TestQualD16OrdinaryReportAvailability(t *testing.T) {
	// The output collector might be asked to run before an operator has
	// finished preparing the input document. An empty export is not a
	// successful count-only result.
	for _, raw := range [][]byte{nil, []byte("{}")} {
		var output bytes.Buffer
		require.ErrorIs(t, bind(bytes.NewReader(raw), &output), errBinding)
		require.Empty(t, output.Bytes())
		_, err := publicObservation(raw)
		require.ErrorIs(t, err, errBinding)
	}
	// The detached ordinary phase is complete, but its immutable package
	// has not arrived. Keep the original phase representation unchanged.
	report := d16qualification.OriginalStore(d16qualification.Binding{Role: "observer1"}, time.UnixMilli(1720000000000), 0)
	phase, err := json.Marshal(report)
	require.NoError(t, err)
	got, err := publicObservation(phase)
	require.NoError(t, err)
	require.Equal(t, report, got)
	for _, request := range []bindingRequest{
		{ObservationBytes: phase},
		{Operation: "fresh_ceb_disposition", Observations: [][]byte{phase}},
		{Operation: "fresh_restriction_disposition", Observations: [][]byte{phase}},
		{Operation: "fresh_inventory_disposition", Observations: [][]byte{phase}},
		{Operation: "fresh_ceb_disposition", Observations: [][]byte{nil}},

		{Operation: "report-not-selected"},
		{Operation: "m8_public_registry", ObservationBytes: phase},
	} {
		raw, err := json.Marshal(request)
		require.NoError(t, err)
		var output bytes.Buffer
		require.ErrorIs(t, bind(bytes.NewReader(raw), &output), errBinding)
		require.Empty(t, output.Bytes())
	}
	readback, err := publicObservation(phase)
	require.NoError(t, err)
	require.Equal(t, report, readback)
	require.Nil(t, readback.Classes.AuthorityVersions.Count)
}
