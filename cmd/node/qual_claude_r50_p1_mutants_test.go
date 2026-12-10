package main

import (
	"testing"

	"github.com/multiversx/mx-chain-go/config"
	"github.com/stretchr/testify/require"
)

// TEST ONLY profile members. A refused params section keeps both the startup
// refusal and the reader's own refusal identity, and returns no minimum.
func TestQualClaudeR50StartupParamsRefusalIdentity(t *testing.T) {
	for _, tc := range []struct {
		name, params string
		want         error
	}{
		{"profile params", `"params":{"min_timelock":{"TEST":0}}`, config.ErrDRWAProfileParams},
		{"position bounds", `"params":{"p1_position_bounds":{"max_legs":0,"max_keys":1,"leaf_version":0}}`, config.ErrDRWAPositionBoundsUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			minimum, _, err := readDRWAStartupMinimum(f1ClassProfileRecord(t, f1ProfilePrefix+`, `+tc.params+`}`))
			require.ErrorIs(t, err, errDRWAStartupRecord)
			require.ErrorIs(t, err, tc.want)
			require.Equal(t, config.DRWAMinimumGenesis{}, minimum)
		})
	}
}
