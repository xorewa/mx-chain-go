package drwa

import (
	"fmt"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/batch"
	"github.com/stretchr/testify/require"
)

// Check the framing length transition for detached synthetic representations.
// The expected byte count comes from the pinned native serializer rather than
// duplicating the sizing arithmetic. No real admission or state is involved.
func TestQualSP228CapacityLengthTransitions(t *testing.T) {
	for _, tc := range []struct {
		width  int
		counts []int
	}{
		{32, []int{419, 420, 421}},
		{127, []int{119, 120, 121}},
		{128, []int{119, 120, 121}},
		{129, []int{119, 120, 121}},
	} {
		for _, count := range tc.counts {
			t.Run(fmt.Sprintf("%d/%d", tc.width, count), func(t *testing.T) {
				fields := make([][]byte, count)
				for i := range fields {
					id := make([]byte, tc.width)
					id[0], id[1] = byte(i>>8), byte(i)
					field, err := batch.New(id, []byte{byte(i % 2)}).Marshal()
					require.NoError(t, err)
					fields[i] = field
				}
				nested, err := batch.New(fields...).Marshal()
				require.NoError(t, err)
				encoded, err := batch.New(make([]byte, 8), make([]byte, 8), make([]byte, tc.width), nested).Marshal()
				require.NoError(t, err)
				exact := uint64(len(encoded))
				require.True(t, governedActionCapacityFits(uint64(count), uint64(tc.width), exact))
				require.True(t, governedActionCapacityFits(uint64(count), uint64(tc.width), exact+1))
				// A local configuration with one byte less than its declared
				// serialized representation must not be accepted.
				require.False(t, governedActionCapacityFits(uint64(count), uint64(tc.width), exact-1))
			})
		}
	}
}
