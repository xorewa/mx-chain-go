package drwa

import (
	"fmt"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/batch"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"
)

// The expected lengths are obtained by encoding the documented native Batch
// representation. They do not use the production sizing arithmetic or invoke
// admission, authority, or state transitions.
func qualSP228EncodedLength(t *testing.T, ordinary, protected, hashBytes int) uint64 {
	t.Helper()
	members := make([][]byte, 0, ordinary+protected)
	for i := 0; i < ordinary+protected; i++ {
		id := make([]byte, hashBytes)
		id[0] = byte(i)
		category := byte(0)
		if i >= ordinary {
			category = 1
		}
		entry, err := batch.New(id, []byte{category}).Marshal()
		require.NoError(t, err)
		members = append(members, entry)
	}
	entries, err := batch.New(members...).Marshal()
	require.NoError(t, err)
	raw, err := batch.New(make([]byte, 8), make([]byte, 8), make([]byte, hashBytes), entries).Marshal()
	require.NoError(t, err)
	return uint64(len(raw))
}

func TestQualSP228MeasuredCapacityFootprint(t *testing.T) {
	comparisons := 0
	for _, width := range []int{16, 32, 127, 128} {
		for ordinary := 0; ordinary <= 3; ordinary++ {
			for protected := 1; protected <= 3; protected++ {
				name := fmt.Sprintf("%d/%d/%d", width, ordinary, protected)
				t.Run(name, func(t *testing.T) {
					empty := qualSP228EncodedLength(t, 0, 0, width)
					ordinaryOnly := qualSP228EncodedLength(t, ordinary, 0, width)
					protectedOnly := qualSP228EncodedLength(t, 0, protected, width)
					total := qualSP228EncodedLength(t, ordinary, protected, width)
					got, ok := measureGovernedActionCapacity(uint64(ordinary+protected), uint64(ordinary), uint64(protected), uint64(width), total)
					require.True(t, ok)
					require.Equal(t, empty, got.emptyBytes)
					require.Equal(t, ordinaryOnly, got.ordinaryOnlyBytes)
					require.Equal(t, protectedOnly, got.protectedOnlyBytes)
					require.Equal(t, total, got.totalBytes)
					comparisons += 4
				})
			}
		}
	}
	require.Equal(t, 192, comparisons)
	t.Logf("independent aggregate-byte comparisons: %d", comparisons)
}

func TestQualSP228MeasuredCapacityLocalConfigurationErrors(t *testing.T) {
	for _, tc := range [][5]uint64{
		{2, 3, 1, 32, 4096},
		{2, 1, 2, 32, 4096},
		{2, 2, 0, 32, 4096},
		{2, 1, 1, 32, 32},
	} {
		got, ok := measureGovernedActionCapacity(tc[0], tc[1], tc[2], tc[3], tc[4])
		require.False(t, ok)
		require.Equal(t, governedActionCapacityFootprint{}, got)
	}
}

func TestQualSP228ConstructorRetainsMeasuredFootprint(t *testing.T) {
	f := qualGovernedActionNew(t)
	g, err := newGovernedActionRecords(f.s, f.o, &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b(), 4096,
		[]byte("n"), 5, 2, 3, f.h, qualClockSource(f.c, f.s))
	require.NoError(t, err)
	require.NotNil(t, g)
	require.Equal(t, qualSP228EncodedLength(t, 0, 0, 32), g.aggregateFootprint.emptyBytes)
	require.Equal(t, qualSP228EncodedLength(t, 2, 0, 32), g.aggregateFootprint.ordinaryOnlyBytes)
	require.Equal(t, qualSP228EncodedLength(t, 0, 3, 32), g.aggregateFootprint.protectedOnlyBytes)
	require.Equal(t, qualSP228EncodedLength(t, 2, 3, 32), g.aggregateFootprint.totalBytes)
}
