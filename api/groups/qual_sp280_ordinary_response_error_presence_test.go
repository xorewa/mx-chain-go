package groups

import (
	"encoding/json"
	"testing"

	"github.com/multiversx/mx-chain-go/api/shared"
	"github.com/stretchr/testify/require"
)

// This exercises the detached ordinary response shape, not any native
// operation, source authentication or observation outcome.
func TestQualSP280OrdinaryResponseExplicitErrorPresence(t *testing.T) {
	type display struct {
		Label string `json:"label"`
	}
	want := display{Label: "ordinary public display"}
	wire, err := json.Marshal(shared.GenericAPIResponse{
		Data: want, Code: shared.ReturnCodeSuccess, Error: "",
	})
	require.NoError(t, err)
	got, err := decodePublicObservationResponse[display](wire)
	require.NoError(t, err)
	require.Equal(t, want, *got)

	// A missing, null, or populated error member is not the explicitly
	// successful legacy response produced by GenericAPIResponse.
	for _, tt := range []struct {
		name string
		edit func(map[string]any)
	}{
		{"absent error", func(m map[string]any) { delete(m, "error") }},
		{"unavailable error", func(m map[string]any) { m["error"] = nil }},
		{"ordinary error", func(m map[string]any) { m["error"] = "unavailable" }},
		{"absent data", func(m map[string]any) { delete(m, "data") }},
		{"non-success response", func(m map[string]any) { m["code"] = shared.ReturnCodeInternalError }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var fields map[string]any
			require.NoError(t, json.Unmarshal(wire, &fields))
			tt.edit(fields)
			encoded, err := json.Marshal(fields)
			require.NoError(t, err)
			got, err := decodePublicObservationResponse[display](encoded)
			require.ErrorIs(t, err, shared.ErrMalformedObservation)
			require.Nil(t, got)
		})
	}
	// A truncated ordinary response is likewise unavailable for decoding.
	got, err = decodePublicObservationResponse[display](wire[:len(wire)-1])
	require.ErrorIs(t, err, shared.ErrMalformedObservation)
	require.Nil(t, got)
}
