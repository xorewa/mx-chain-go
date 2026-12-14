package config

import (
	"math"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestX51EffectiveProposalNonceGapPreservesConfiguredMinimum(t *testing.T) {
	for _, tc := range []struct {
		name             string
		configured, want uint64
	}{
		{"unset", 0, 10},
		{"below minimum", 9, 10},
		{"at minimum", 10, 10},
		{"above minimum", 11, 11},
		{"maximum", math.MaxUint64, math.MaxUint64},
	} {
		t.Run(tc.name, func(t *testing.T) {
			actual := (GeneralSettingsConfig{MaxProposalNonceGap: tc.configured}).EffectiveMaxProposalNonceGap()
			require.Equal(t, tc.want, actual)
		})
	}
}
