package drwa

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
)

// Detached typed labels only: neither the executing state nor any admission,
// withdrawal or re-admission operation is read or exercised.
func TestQualSP231Z7DetachedStatusLabelDisplay(t *testing.T) {
	for _, tc := range []struct {
		status admissionDecisionStatus
		label  string
	}{
		{admissionDecisionAbsent, "ABSENT"},
		{admissionDecisionAdmitted, "ADMITTED"},
		{admissionDecisionWithdrawn, "WITHDRAWN"},
	} {
		t.Run(tc.label, func(t *testing.T) {
			encoded, err := json.Marshal(tc.status)
			require.NoError(t, err)
			require.Equal(t, `"`+tc.label+`"`, string(encoded))
			var readback string
			require.NoError(t, json.Unmarshal(encoded, &readback))
			require.Equal(t, tc.label, readback)
			var typed admissionDecisionStatus
			require.NoError(t, json.Unmarshal(encoded, &typed))
			require.Equal(t, tc.status, typed)
		})
	}
}
