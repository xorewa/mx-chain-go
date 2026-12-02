package systemSmartContracts

import (
	"math"
	"testing"

	"github.com/stretchr/testify/require"
)

// Pure budget admission checks. No chain state or transaction is created.
func TestQualF6RegistrationGasCoversCombinedCharges(t *testing.T) {
	for _, c := range []struct {
		name                        string
		available, native, carriers uint64
		want                        bool
	}{
		{"no remaining charge", 0, 0, 0, true},
		{"combined exact", 10, 4, 6, true},
		{"combined short", 9, 4, 6, false},
		{"native alone exceeds budget", 0, 1, 0, false},
		{"carrier alone exact", 6, 0, 6, true},
		{"native alone exact", 4, 4, 0, true},
		{"maximum exact", math.MaxUint64, math.MaxUint64, 0, true},
		{"combined overflow", math.MaxUint64, math.MaxUint64, 1, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			require.Equal(t, c.want, registrationGasCovers(c.available, c.native, c.carriers))
		})
	}
}
