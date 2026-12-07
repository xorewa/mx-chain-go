package drwa

import (
	"math"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/batch"
	"github.com/stretchr/testify/require"
)

// Independent arithmetic for small resource-only tree shapes. Individual
// entries are detached synthetic documents, never native authority or
// operations. The resource plan is compared to actual native Batch framing.
func TestQualR41SP228NestingCapacityModel(t *testing.T) {
	for roots := 1; roots <= 3; roots++ {
		for children := 0; children <= 3; children++ {
			for depth := 0; depth <= 3; depth++ {
				if depth != 0 && children == 0 {
					continue
				}
				count := roots
				level := roots
				for step := 0; step < depth; step++ {
					level *= children
					count += level
				}
				const ordinary = 2
				raw, err := batch.New([]byte("document"), []byte("detached record")).Marshal()
				require.NoError(t, err)
				record := uint64(len("document key") + len(raw))
				bytes := uint64(count) * record
				aggregate := qualSP228EncodedLength(t, ordinary, count, 32)
				got, ok := measureRecoveryNestingCapacity(ordinary, uint64(count), uint64(roots),
					uint64(children), uint64(depth), record, bytes, 32, aggregate)
				require.True(t, ok)
				require.Equal(t, uint64(count), got.protectedEntries)
				require.Equal(t, bytes, got.protectedRecordBytes)
				require.Equal(t, aggregate, got.aggregate.totalBytes)
				require.Equal(t, qualSP228EncodedLength(t, 0, count, 32), got.aggregate.protectedOnlyBytes)
			}
		}
	}
}

// Configuration diagnostics only, using fictional units. The inputs are not
// proposed network limits or live recovery cases.
func TestQualR41SP228NestingCapacityConfiguration(t *testing.T) {
	for _, inputs := range [][9]uint64{
		{2, 5, 0, 1, 1, 10, 50, 32, 4096},
		{2, 1, 2, 1, 0, 10, 50, 32, 4096},
		{2, 5, 1, 1, 1, 0, 50, 32, 4096},
		{2, 5, 1, 0, 1, 10, 50, 32, 4096},
		{2, 1, 1, 1, 1, 10, 50, 32, 4096},
		{2, 2, 1, 2, 1, 10, 50, 32, 4096},
		{2, 3, 1, 1, 2, 10, 29, 32, 4096},
		{math.MaxUint64, 2, 1, 1, 1, 10, 50, 32, 4096},
		{2, 5, 1, 1, 1, 10, 50, 32, 50},
		{2, math.MaxUint64, 1, 2, math.MaxUint64, 10, 50, 32, 4096},
	} {
		got, ok := measureRecoveryNestingCapacity(inputs[0], inputs[1], inputs[2], inputs[3], inputs[4],
			inputs[5], inputs[6], inputs[7], inputs[8])
		require.False(t, ok)
		require.Equal(t, recoveryNestingCapacity{}, got)
	}
}
